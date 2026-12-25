package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
)

// PlainUDPOptions configures optional Wire v3 features on a client Plain-UDP
// connection. Zero values preserve exact Wire v2 behavior.
type PlainUDPOptions struct {
	FECMode   string // "", "auto", "on", "off"
	HARQ      bool
	Calibrate bool
	QUICLook  bool
	LookName  string
	UDPPorts  []int
	Cipher    string // "", "xchacha20-poly1305", "aes-256-gcm"
}

var udpReadPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

type plainUDPConn struct {
	sessionID  uint64
	conn       net.PacketConn
	serverMu   sync.RWMutex
	serverAddr *net.UDPAddr
	codec      *plainudp.Codec
	opts       PlainUDPOptions
	routeCID   [8]byte
	quicPN     atomic.Uint32

	sizingMu   sync.RWMutex
	sizingCfg  plainudp.SizingConfig
	reasm      *plainudp.FragReassembler
	autoFEC    *plainudp.AutoFECController
	pathSel    *plainudp.PathSelector

	calibMu      sync.Mutex
	calibWaiters map[uint32]chan struct{}
	pongWaiters  map[uint32]chan struct{}

	closed    atomic.Bool
	replayMu  sync.Mutex
	replay    plainudp.ResponseReplayWindow
	owner     *Client
	opening   *rawOpening
	bgCancel  context.CancelFunc
	closeOnce sync.Once
	closeErr  error
}

func newPlainUDPCodecForOpts(psk []byte, serverID, cipherName string) (*plainudp.Codec, error) {
	if strings.EqualFold(strings.TrimSpace(cipherName), "aes-256-gcm") {
		return plainudp.NewCodecAES256GCM(psk, serverID)
	}
	return plainudp.NewCodec(psk, serverID)
}

func newPlainUDPConn(
	ctx context.Context,
	server string,
	psk []byte,
	serverID string,
	listenPacket func(ctx context.Context, network, addr string) (net.PacketConn, error),
	resolveUDPFn func(ctx context.Context, network, addr string) (*net.UDPAddr, error),
	dialPackets ...func(context.Context, *net.UDPAddr) (net.PacketConn, error),
) (*plainUDPConn, error) {
	return newPlainUDPConnWithOptions(ctx, server, psk, serverID, PlainUDPOptions{}, listenPacket, resolveUDPFn, dialPackets...)
}

func newPlainUDPConnWithOptions(
	ctx context.Context,
	server string,
	psk []byte,
	serverID string,
	opts PlainUDPOptions,
	listenPacket func(ctx context.Context, network, addr string) (net.PacketConn, error),
	resolveUDPFn func(ctx context.Context, network, addr string) (*net.UDPAddr, error),
	dialPackets ...func(context.Context, *net.UDPAddr) (net.PacketConn, error),
) (*plainUDPConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	srvAddr, err := resolveUDP(ctx, server, resolveUDPFn)
	if err != nil {
		return nil, fmt.Errorf("resolve server udp addr %q: %w", server, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var conn net.PacketConn
	if len(dialPackets) > 0 && dialPackets[0] != nil {
		conn, err = dialPackets[0](ctx, srvAddr)
		if err != nil {
			return nil, err
		}
	} else if listenPacket != nil {
		pconn, err := listenPacket(ctx, "udp", ":0")
		if err != nil {
			return nil, fmt.Errorf("listen custom packet: %w", err)
		}
		conn = pconn
	} else {
		c, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, fmt.Errorf("listen local udp: %w", err)
		}
		conn = c
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if uc, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
		_ = uc.SetReadBuffer(8 << 20)
	}
	if uc, ok := conn.(interface{ SetWriteBuffer(int) error }); ok {
		_ = uc.SetWriteBuffer(8 << 20)
	}

	var sessionBytes [8]byte
	if _, err := io.ReadFull(rand.Reader, sessionBytes[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("generate session ID: %w", err)
	}
	sessionID := binary.BigEndian.Uint64(sessionBytes[:])

	activePSK := psk
	var routeCID [8]byte
	if opts.QUICLook {
		lookName := strings.TrimSpace(opts.LookName)
		if lookName == "" {
			lookName = "cloudflare.com"
		}
		offer, err := plainudp.BuildQUICLookInitial(psk, sessionID, lookName, time.Now())
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if _, err := conn.WriteTo(offer.WirePacket, srvAddr); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("quiclook initial send: %w", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		respBuf := make([]byte, 2048)
		rn, _, err := conn.ReadFrom(respBuf)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("quiclook handshake read: %w", err)
		}
		hybridPSK, err := plainudp.CompleteQUICLookHandshake(psk, offer, respBuf[:rn])
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("quiclook handshake verify: %w", err)
		}
		activePSK = hybridPSK[:]
		routeCID = plainudp.DeriveRouteCID(activePSK, sessionID)
	}

	codec, err := newPlainUDPCodecForOpts(activePSK, serverID, opts.Cipher)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	outerOverhead := 0
	if opts.QUICLook {
		outerOverhead = plainudp.QUICShortHeaderSize
	}

	var autoFEC *plainudp.AutoFECController
	switch strings.ToLower(strings.TrimSpace(opts.FECMode)) {
	case "auto":
		autoFEC = plainudp.NewAutoFECController(plainudp.AutoFECConfig{Mode: plainudp.FECModeAuto, EnableHARQ: opts.HARQ})
	case "on":
		autoFEC = plainudp.NewAutoFECController(plainudp.AutoFECConfig{Mode: plainudp.FECModeOn, EnableHARQ: opts.HARQ})
	}

	var pathSel *plainudp.PathSelector
	if len(opts.UDPPorts) > 1 {
		cands := make([]plainudp.PathCandidate, 0, len(opts.UDPPorts))
		for i, p := range opts.UDPPorts {
			if p >= 1 && p <= 65535 {
				cands = append(cands, plainudp.PathCandidate{
					ID:   uint8(i),
					Addr: &net.UDPAddr{IP: append(net.IP(nil), srvAddr.IP...), Port: p},
				})
			}
		}
		if len(cands) > 1 {
			pathSel = plainudp.NewPathSelector(cands)
		}
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	pc := &plainUDPConn{
		sessionID:    sessionID,
		conn:         conn,
		serverAddr:   srvAddr,
		codec:        codec,
		opts:         opts,
		routeCID:     routeCID,
		sizingCfg:    plainudp.SizingConfig{MaxWire: 1452, OuterOverhead: outerOverhead, Policy: plainudp.PolicyAuto},
		reasm:        plainudp.NewFragReassembler(2*time.Second, 256),
		autoFEC:      autoFEC,
		pathSel:      pathSel,
		calibWaiters: make(map[uint32]chan struct{}),
		pongWaiters:  make(map[uint32]chan struct{}),
		bgCancel:     bgCancel,
	}

	if opts.Calibrate {
		go pc.runBackgroundCalibration(bgCtx)
	}
	if pathSel != nil {
		go pc.runPathProber(bgCtx)
	}
	return pc, nil
}

func (c *plainUDPConn) currentServerAddr() *net.UDPAddr {
	c.serverMu.RLock()
	defer c.serverMu.RUnlock()
	return c.serverAddr
}

func (c *plainUDPConn) setServerAddr(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	c.serverMu.Lock()
	c.serverAddr = addr
	c.serverMu.Unlock()
}

func (c *plainUDPConn) matchesAnyServer(ua *net.UDPAddr) bool {
	if ua == nil {
		return false
	}
	cur := c.currentServerAddr()
	if ua.IP.Equal(cur.IP) && ua.Port == cur.Port {
		return true
	}
	if c.pathSel != nil && ua.IP.Equal(cur.IP) {
		for _, p := range c.opts.UDPPorts {
			if ua.Port == p {
				return true
			}
		}
	}
	return false
}

func (c *plainUDPConn) sendWire(pkt []byte, dst *net.UDPAddr) error {
	if c.opts.QUICLook {
		pn := uint16(c.quicPN.Add(1))
		pkt = plainudp.WrapQUICShortHeader(nil, c.routeCID, pn, pkt)
	}
	_, err := c.conn.WriteTo(pkt, dst)
	return err
}

func (c *plainUDPConn) runBackgroundCalibration(ctx context.Context) {
	outer := 0
	if c.opts.QUICLook {
		outer = plainudp.QUICShortHeaderSize
	}
	res, err := plainudp.RunCalibration(ctx, plainudp.CalibSettings{
		MinWire:       128,
		MaxWireCap:    1472,
		OuterOverhead: outer,
		Retries:       2,
		Timeout:       300 * time.Millisecond,
	}, func(pctx context.Context, probeID uint32, wireLen int) (bool, error) {
		ch := make(chan struct{}, 1)
		c.calibMu.Lock()
		c.calibWaiters[probeID] = ch
		c.calibMu.Unlock()
		defer func() {
			c.calibMu.Lock()
			delete(c.calibWaiters, probeID)
			c.calibMu.Unlock()
		}()

		pkt, err := c.codec.EncodeCalibProbe(c.sessionID, probeID, wireLen, outer, time.Now())
		if err != nil {
			return false, err
		}
		if err := c.sendWire(pkt, c.currentServerAddr()); err != nil {
			return false, err
		}
		select {
		case <-ch:
			return true, nil
		case <-pctx.Done():
			return false, pctx.Err()
		}
	})
	if err == nil && res.MaxWire >= 200 {
		c.sizingMu.Lock()
		c.sizingCfg.MaxWire = res.MaxWire
		c.sizingCfg.Window = res.Window
		c.sizingMu.Unlock()
	}
}

func (c *plainUDPConn) runPathProber(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var probeID uint32
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for i, port := range c.opts.UDPPorts {
				if ctx.Err() != nil {
					return
				}
				probeID++
				cur := c.currentServerAddr()
				target := &net.UDPAddr{IP: append(net.IP(nil), cur.IP...), Port: port}
				c.pathSel.RecordProbeSent(uint8(i))
				now := time.Now()
				pkt, err := c.codec.EncodePathProbe(c.sessionID, probeID, uint8(i), now.UnixNano(), now)
				if err != nil {
					continue
				}
				_ = c.sendWire(pkt, target)
			}
		}
	}
}

func (c *plainUDPConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	if c.closed.Load() {
		return 0, nil, net.ErrClosed
	}

	bufPtr := udpReadPool.Get().(*[]byte)
	defer udpReadPool.Put(bufPtr)

	for {
		readN, remoteAddr, err := c.conn.ReadFrom(*bufPtr)
		if err != nil {
			return 0, nil, err
		}

		if ua, ok := remoteAddr.(*net.UDPAddr); ok && !c.matchesAnyServer(ua) {
			continue
		}

		raw := (*bufPtr)[:readN]
		if c.opts.QUICLook {
			cid, inner, uerr := plainudp.UnwrapQUICShortHeader(raw)
			if uerr != nil || cid != c.routeCID {
				continue
			}
			raw = inner
		}

		now := time.Now()
		fr, ferr := c.codec.DecodeRawFrame(raw, plainudp.DirServerToClient, now)
		if ferr != nil || fr.SessionID != c.sessionID {
			continue
		}

		c.replayMu.Lock()
		if c.closed.Load() {
			c.replayMu.Unlock()
			return 0, nil, net.ErrClosed
		}
		accepted := c.replay.Accept(fr.Seq, fr.Timestamp)
		c.replayMu.Unlock()
		if !accepted {
			continue
		}

		switch fr.FrameType {
		case plainudp.FrameCalibReply:
			if pid, ok := plainudp.ParseCalibReply(fr.Body); ok {
				c.calibMu.Lock()
				if ch := c.calibWaiters[pid]; ch != nil {
					select {
					case ch <- struct{}{}:
					default:
					}
				}
				c.calibMu.Unlock()
			}
			continue
		case plainudp.FramePathPong:
			if c.pathSel != nil {
				if _, cSend, sRecv, pathID, ok := plainudp.ParsePathPong(fr.Body); ok {
					if migrated, next := c.pathSel.RecordProbePong(pathID, cSend, sRecv, now.UnixNano(), now); migrated && next.Addr != nil {
						c.setServerAddr(next.Addr)
					}
				}
			}
			continue
		case plainudp.FrameFrag:
			assembled, complete, rerr := c.reasm.Push(fr.SessionID, fr.Body, now)
			if rerr != nil || !complete {
				continue
			}
			targetAddrStr, payload, derr := plainudp.DecodeInnerBody(assembled)
			if derr != nil {
				continue
			}
			return copy(p, payload), parseUDPAddr(targetAddrStr), nil
		default:
			targetAddrStr, payload, derr := plainudp.DecodeInnerBody(fr.Body)
			if derr != nil {
				continue
			}
			return copy(p, payload), parseUDPAddr(targetAddrStr), nil
		}
	}
}

func (c *plainUDPConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}

	address := formatDatagramAddress(addr)
	now := time.Now()
	dst := c.currentServerAddr()

	c.sizingMu.RLock()
	cfg := c.sizingCfg
	c.sizingMu.RUnlock()

	if cfg.Window.Active() || c.opts.Calibrate || c.opts.QUICLook {
		pkts, err := c.codec.EncodePacketShaped(plainudp.DirClientToServer, c.sessionID, address, p, now, cfg)
		if err != nil {
			return 0, err
		}
		for _, pkt := range pkts {
			if err := c.sendWire(pkt, dst); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}

	packet, err := c.codec.EncodePacket(nil, plainudp.DirClientToServer, c.sessionID, address, p, now)
	if err != nil {
		return 0, err
	}
	if err := c.sendWire(packet, dst); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *plainUDPConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.bgCancel != nil {
			c.bgCancel()
		}
		if c.opening != nil {
			c.opening.close()
		}
		c.closeErr = c.conn.Close()
		c.replayMu.Lock()
		c.replay = plainudp.ResponseReplayWindow{}
		c.replayMu.Unlock()
		if c.owner != nil {
			c.owner.releaseRaw(c)
		}
	})
	return c.closeErr
}

func (c *plainUDPConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *plainUDPConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *plainUDPConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *plainUDPConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
