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
	FECMode    string // "", "auto", "on", "off"
	HARQ       bool
	Calibrate  bool
	CalibCache *plainUDPCalibCache // optional shared calibration cache across sessions
	QUICLook   bool
	LookName   string
	UDPPorts   []int
	Cipher     string // "", "xchacha20-poly1305", "aes-256-gcm"
}

const defaultCalibCacheTTL = 10 * time.Minute

type cachedCalibEntry struct {
	res      plainudp.CalibResult
	rtt      time.Duration
	cachedAt time.Time
}

// plainUDPCalibCache shares calibrated PMTU, drop-window, and RTT measurements
// across Plain-UDP sessions belonging to the same Client so new sessions start
// with calibrated sizing immediately (0-RTT) without repeating probe bursts.
type plainUDPCalibCache struct {
	mu      sync.RWMutex
	entries map[string]cachedCalibEntry
	ttl     time.Duration
}

func newPlainUDPCalibCache(ttl time.Duration) *plainUDPCalibCache {
	if ttl <= 0 {
		ttl = defaultCalibCacheTTL
	}
	return &plainUDPCalibCache{
		entries: make(map[string]cachedCalibEntry),
		ttl:     ttl,
	}
}

func (cc *plainUDPCalibCache) Get(addrKey string, now time.Time) (plainudp.CalibResult, bool) {
	res, _, ok := cc.GetWithRTT(addrKey, now)
	return res, ok
}

func (cc *plainUDPCalibCache) GetWithRTT(addrKey string, now time.Time) (plainudp.CalibResult, time.Duration, bool) {
	if cc == nil || addrKey == "" {
		return plainudp.CalibResult{}, 0, false
	}
	cc.mu.RLock()
	e, ok := cc.entries[addrKey]
	ttl := cc.ttl
	cc.mu.RUnlock()
	if !ok || e.res.MaxWire < 200 || now.Sub(e.cachedAt) > ttl {
		return plainudp.CalibResult{}, 0, false
	}
	return e.res, e.rtt, true
}

func (cc *plainUDPCalibCache) Put(addrKey string, res plainudp.CalibResult, now time.Time) {
	cc.PutWithRTT(addrKey, res, 0, now)
}

func (cc *plainUDPCalibCache) PutWithRTT(addrKey string, res plainudp.CalibResult, rtt time.Duration, now time.Time) {
	if cc == nil || addrKey == "" || res.MaxWire < 200 {
		return
	}
	cc.mu.Lock()
	if cc.entries == nil {
		cc.entries = make(map[string]cachedCalibEntry)
	}
	if len(cc.entries) >= 64 {
		for k, e := range cc.entries {
			if now.Sub(e.cachedAt) > cc.ttl {
				delete(cc.entries, k)
			}
		}
	}
	cc.entries[addrKey] = cachedCalibEntry{res: res, rtt: rtt, cachedAt: now}
	cc.mu.Unlock()
}

func (cc *plainUDPCalibCache) Invalidate(addrKey string) {
	if cc == nil || addrKey == "" {
		return
	}
	cc.mu.Lock()
	delete(cc.entries, addrKey)
	cc.mu.Unlock()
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

	sizingMu  sync.RWMutex
	sizingCfg plainudp.SizingConfig
	reasm     *plainudp.FragReassembler
	autoFEC   *plainudp.AutoFECController
	fecSend   *plainudp.FECSender
	fecRecv   *plainudp.FECReceiver
	pathSel   *plainudp.PathSelector

	pendingMu   sync.Mutex
	pendingRead [][]byte

	calibMu       sync.Mutex
	calibWaiters  map[uint32]chan struct{}
	pongWaiters   map[uint32]chan struct{}
	calibCache    *plainUDPCalibCache
	calibRunMu    sync.Mutex
	calibCancel   context.CancelFunc
	calibRuns     atomic.Uint64
	lastRTTNs     atomic.Int64
	lastSyncRTTNs atomic.Int64
	lastSyncAtNs  atomic.Int64
	syncMu        sync.Mutex
	syncRemaining atomic.Int32
	syncNextAtNs  atomic.Int64
	syncDataPkts  atomic.Int32
	sendMu        sync.Mutex

	closed    atomic.Bool
	replayMu  sync.Mutex
	replay    plainudp.ResponseReplayWindow
	owner     *Client
	opening   *rawOpening
	bgCtx     context.Context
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
	var initialRTT time.Duration
	if opts.QUICLook {
		lookName := strings.TrimSpace(opts.LookName)
		if lookName == "" {
			lookName = "cloudflare.com"
		}
		hsStart := time.Now()
		offer, err := plainudp.BuildQUICLookInitial(psk, sessionID, lookName, hsStart)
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
		initialRTT = time.Since(hsStart)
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
	var fecSend *plainudp.FECSender
	var fecRecv *plainudp.FECReceiver
	switch strings.ToLower(strings.TrimSpace(opts.FECMode)) {
	case "auto":
		autoFEC = plainudp.NewAutoFECController(plainudp.AutoFECConfig{Mode: plainudp.FECModeAuto, EnableHARQ: opts.HARQ})
		fecSend = plainudp.NewFECSender(autoFEC)
		fecRecv = plainudp.NewFECReceiver(opts.HARQ)
	case "on":
		autoFEC = plainudp.NewAutoFECController(plainudp.AutoFECConfig{Mode: plainudp.FECModeOn, EnableHARQ: opts.HARQ})
		fecSend = plainudp.NewFECSender(autoFEC)
		fecRecv = plainudp.NewFECReceiver(opts.HARQ)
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
	sizingCfg := plainudp.SizingConfig{MaxWire: 1452, OuterOverhead: outerOverhead, Policy: plainudp.PolicyAuto}
	needInitialCalib := opts.Calibrate
	var cachedRTT time.Duration
	if opts.Calibrate && opts.CalibCache != nil {
		if cached, rtt, ok := opts.CalibCache.GetWithRTT(srvAddr.String(), time.Now()); ok {
			sizingCfg.MaxWire = cached.MaxWire
			sizingCfg.Window = cached.Window
			cachedRTT = rtt
			needInitialCalib = false
		}
	}
	pc := &plainUDPConn{
		sessionID:    sessionID,
		conn:         conn,
		serverAddr:   srvAddr,
		codec:        codec,
		opts:         opts,
		routeCID:     routeCID,
		sizingCfg:    sizingCfg,
		reasm:        plainudp.NewFragReassembler(2*time.Second, 256),
		autoFEC:      autoFEC,
		fecSend:      fecSend,
		fecRecv:      fecRecv,
		pathSel:      pathSel,
		calibWaiters: make(map[uint32]chan struct{}),
		pongWaiters:  make(map[uint32]chan struct{}),
		calibCache:   opts.CalibCache,
		bgCtx:        bgCtx,
		bgCancel:     bgCancel,
	}

	if cachedRTT > 0 {
		pc.updateRTT(cachedRTT, false)
	}
	if initialRTT > 0 {
		pc.updateRTT(initialRTT, false)
	}

	if needInitialCalib {
		pc.startCalibrationFor(srvAddr)
	} else if pc.isWireV3Enabled() {
		// Announce Wire v3 capabilities, cached PMTU/DropWindow, and RTT with
		// bounded UDP retry until acknowledged so losing the first sync packet
		// never disables v3 loss feedback or downlink shaping.
		pc.armSessionSync(srvAddr, time.Now())
	}
	if fecSend != nil || fecRecv != nil {
		go pc.runFECMaintenance(bgCtx)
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

// sendEncodedOne and sendEncoded serialize wire sequence allocation inside
// c.codec.Encode* with c.sendWire so concurrent sender goroutines (WriteTo,
// runFECMaintenance, runPathProber, ReadFrom feedback, calibration) never emit
// out-of-order sequence numbers that would trigger false peer loss reports.
func (c *plainUDPConn) sendEncodedOne(dst *net.UDPAddr, encode func() ([]byte, error)) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	pkt, err := encode()
	if err != nil {
		return err
	}
	return c.sendWire(pkt, dst)
}

func (c *plainUDPConn) sendEncoded(dst *net.UDPAddr, encode func() ([][]byte, error)) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	pkts, err := encode()
	if err != nil {
		return err
	}
	for _, pkt := range pkts {
		if err := c.sendWire(pkt, dst); err != nil {
			return err
		}
	}
	return nil
}

func (c *plainUDPConn) isWireV3Enabled() bool {
	return c.fecSend != nil ||
		c.opts.Calibrate ||
		c.opts.QUICLook ||
		len(c.opts.UDPPorts) > 1 ||
		strings.EqualFold(strings.TrimSpace(c.opts.Cipher), "aes-256-gcm")
}

func (c *plainUDPConn) sendSessionSync(dst *net.UDPAddr, now time.Time) {
	if c == nil || c.closed.Load() || dst == nil || c.codec == nil {
		return
	}
	c.sizingMu.RLock()
	cfg := c.sizingCfg
	c.sizingMu.RUnlock()

	var flags uint8
	if c.fecSend != nil || c.fecRecv != nil {
		flags |= plainudp.SessionSyncFlagFEC
	}
	if c.opts.HARQ && (c.fecSend != nil || c.fecRecv != nil) {
		flags |= plainudp.SessionSyncFlagHARQ
	}
	if cfg.Policy == plainudp.PolicySplit {
		flags |= plainudp.SessionSyncFlagPolicySplit
	}

	rtt := time.Duration(c.lastRTTNs.Load())
	frame := plainudp.EncodeSessionSyncFrame(plainudp.SessionSyncInfo{
		MaxWire: cfg.MaxWire,
		Window:  cfg.Window,
		RTT:     rtt,
		Flags:   flags,
	})
	err := c.sendEncodedOne(dst, func() ([]byte, error) {
		return c.codec.EncodeControlFrameShaped(plainudp.DirClientToServer, c.sessionID, frame, now, cfg)
	})
	if err == nil {
		c.lastSyncRTTNs.Store(int64(rtt))
		c.lastSyncAtNs.Store(now.UnixNano())
	}
}

func (c *plainUDPConn) armSessionSync(dst *net.UDPAddr, now time.Time) {
	if c == nil || c.closed.Load() || dst == nil || !c.isWireV3Enabled() {
		return
	}
	c.syncMu.Lock()
	c.syncRemaining.Store(2)
	c.syncDataPkts.Store(0)
	c.syncNextAtNs.Store(now.Add(15 * time.Millisecond).UnixNano())
	c.syncMu.Unlock()
	c.sendSessionSync(dst, now)
}

func (c *plainUDPConn) maybeRetrySessionSync(dst *net.UDPAddr, now time.Time, fromWrite bool) {
	if c == nil || dst == nil || c.syncRemaining.Load() <= 0 {
		return
	}
	var dataCnt int32
	if fromWrite {
		dataCnt = c.syncDataPkts.Add(1)
	}
	c.syncMu.Lock()
	rem := c.syncRemaining.Load()
	if rem <= 0 {
		c.syncMu.Unlock()
		return
	}
	dueByTime := now.UnixNano() >= c.syncNextAtNs.Load()
	dueByCount := fromWrite && rem == 2 && dataCnt >= 4
	if !dueByTime && !dueByCount {
		c.syncMu.Unlock()
		return
	}
	rem = c.syncRemaining.Add(-1)
	if rem > 0 {
		c.syncNextAtNs.Store(now.Add(30 * time.Millisecond).UnixNano())
	}
	c.syncMu.Unlock()
	c.sendSessionSync(dst, now)
}

func (c *plainUDPConn) updateRTT(rtt time.Duration, syncPeer bool) {
	if rtt <= 0 {
		return
	}
	prev := time.Duration(c.lastRTTNs.Load())
	smoothed := rtt
	if prev > 0 {
		smoothed = (3*prev + rtt) / 4
	}
	c.lastRTTNs.Store(int64(smoothed))
	if c.fecSend != nil {
		c.fecSend.SetRTT(rtt)
	}
	if c.fecRecv != nil {
		c.fecRecv.SetRTT(rtt)
	}
	if !syncPeer || !c.isWireV3Enabled() {
		return
	}
	now := time.Now()
	syncedRTT := time.Duration(c.lastSyncRTTNs.Load())
	lastSyncAt := c.lastSyncAtNs.Load()
	diff := smoothed - syncedRTT
	if diff < 0 {
		diff = -diff
	}
	if syncedRTT == 0 || (diff*5 >= syncedRTT && now.UnixNano()-lastSyncAt >= int64(2*time.Second)) {
		c.armSessionSync(c.currentServerAddr(), now)
	}
}

func (c *plainUDPConn) startCalibrationFor(target *net.UDPAddr) {
	if target == nil || c.bgCtx == nil {
		return
	}
	targetCopy := &net.UDPAddr{IP: append(net.IP(nil), target.IP...), Port: target.Port, Zone: target.Zone}
	c.calibRunMu.Lock()
	if c.calibCancel != nil {
		c.calibCancel()
	}
	ctx, cancel := context.WithCancel(c.bgCtx)
	c.calibCancel = cancel
	c.calibRunMu.Unlock()
	c.calibRuns.Add(1)
	go func() {
		defer cancel()
		c.runBackgroundCalibration(ctx, targetCopy)
	}()
}

func (c *plainUDPConn) onPathMigrated(oldAddr, nextAddr *net.UDPAddr) {
	if !c.opts.Calibrate || nextAddr == nil {
		return
	}
	if c.calibCache != nil && oldAddr != nil && oldAddr.String() != nextAddr.String() {
		c.calibCache.Invalidate(oldAddr.String())
	}
	if c.calibCache != nil {
		if cached, cachedRTT, ok := c.calibCache.GetWithRTT(nextAddr.String(), time.Now()); ok {
			c.sizingMu.Lock()
			c.sizingCfg.MaxWire = cached.MaxWire
			c.sizingCfg.Window = cached.Window
			c.sizingMu.Unlock()
			if cachedRTT > 0 {
				c.updateRTT(cachedRTT, false)
			}
			c.armSessionSync(nextAddr, time.Now())
			return
		}
	}
	c.startCalibrationFor(nextAddr)
}

func (c *plainUDPConn) runBackgroundCalibration(ctx context.Context, target *net.UDPAddr) {
	if target == nil {
		target = c.currentServerAddr()
	}
	outer := 0
	if c.opts.QUICLook {
		outer = plainudp.QUICShortHeaderSize
	}
	var measuredRTT time.Duration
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

		sentAt := time.Now()
		if err := c.sendEncodedOne(target, func() ([]byte, error) {
			return c.codec.EncodeCalibProbe(c.sessionID, probeID, wireLen, outer, sentAt)
		}); err != nil {
			return false, err
		}
		select {
		case <-ch:
			sample := time.Since(sentAt)
			if sample > 0 {
				if measuredRTT == 0 {
					measuredRTT = sample
				} else {
					measuredRTT = (3*measuredRTT + sample) / 4
				}
				c.updateRTT(sample, false)
			}
			return true, nil
		case <-pctx.Done():
			return false, pctx.Err()
		}
	})
	if err == nil && res.MaxWire >= 200 {
		now := time.Now()
		if c.calibCache != nil {
			c.calibCache.PutWithRTT(target.String(), res, measuredRTT, now)
		}
		cur := c.currentServerAddr()
		if cur != nil && cur.IP.Equal(target.IP) && cur.Port == target.Port {
			c.sizingMu.Lock()
			c.sizingCfg.MaxWire = res.MaxWire
			c.sizingCfg.Window = res.Window
			c.sizingMu.Unlock()
			c.armSessionSync(target, now)
		}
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
				_ = c.sendEncodedOne(target, func() ([]byte, error) {
					return c.codec.EncodePathProbe(c.sessionID, probeID, uint8(i), now.UnixNano(), now)
				})
			}
		}
	}
}

func (c *plainUDPConn) runFECMaintenance(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			dst := c.currentServerAddr()
			c.maybeRetrySessionSync(dst, now, false)
			c.sizingMu.RLock()
			cfg := c.sizingCfg
			c.sizingMu.RUnlock()
			if c.fecSend != nil {
				for _, rf := range c.fecSend.FlushIdle(now, 12*time.Millisecond) {
					_ = c.sendEncoded(dst, func() ([][]byte, error) {
						return c.codec.EncodeFECFrameShaped(plainudp.DirClientToServer, c.sessionID, rf, now, cfg)
					})
				}
			}
			if c.fecRecv != nil {
				for _, nack := range c.fecRecv.PendingHARQNacks(now) {
					_ = c.sendEncodedOne(dst, func() ([]byte, error) {
						return c.codec.EncodeFrame(plainudp.DirClientToServer, c.sessionID, nack, now)
					})
				}
			}
		}
	}
}

func (c *plainUDPConn) decodeDeliveredBody(body []byte, now time.Time) (string, []byte, bool) {
	if len(body) > 0 && body[0] == plainudp.FrameFrag {
		if c.reasm == nil {
			c.reasm = plainudp.NewFragReassembler(2*time.Second, 256)
		}
		assembled, complete, rerr := c.reasm.Push(c.sessionID, body, now)
		if rerr != nil || !complete {
			return "", nil, false
		}
		body = assembled
	}
	targetAddrStr, payload, derr := plainudp.DecodeInnerBody(body)
	if derr != nil {
		return "", nil, false
	}
	return targetAddrStr, payload, true
}

func (c *plainUDPConn) handleFECFrame(body []byte, isRepair bool, now time.Time) (string, []byte, bool) {
	if c.fecRecv == nil {
		return "", nil, false
	}
	sym, serr := plainudp.ParseFECFrame(body)
	if serr != nil {
		return "", nil, false
	}
	deliveries, derr := c.fecRecv.PushSymbol(sym, isRepair, now)
	if derr != nil || len(deliveries) == 0 {
		return "", nil, false
	}
	var firstTarget string
	var firstPayload []byte
	hasFirst := false
	for _, item := range deliveries {
		if !hasFirst {
			if tAddr, pLoad, ok := c.decodeDeliveredBody(item, now); ok {
				firstTarget, firstPayload = tAddr, pLoad
				hasFirst = true
			}
		} else {
			c.pendingMu.Lock()
			if len(c.pendingRead) < 128 {
				c.pendingRead = append(c.pendingRead, item)
			}
			c.pendingMu.Unlock()
		}
	}
	return firstTarget, firstPayload, hasFirst
}

func (c *plainUDPConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	if c.closed.Load() {
		return 0, nil, net.ErrClosed
	}

	for {
		c.pendingMu.Lock()
		if len(c.pendingRead) == 0 {
			c.pendingMu.Unlock()
			break
		}
		body := c.pendingRead[0]
		c.pendingRead = c.pendingRead[1:]
		c.pendingMu.Unlock()
		if targetAddrStr, payload, ok := c.decodeDeliveredBody(body, time.Now()); ok {
			return copy(p, payload), parseUDPAddr(targetAddrStr), nil
		}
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

		// Close the Auto-FEC feedback loop from authenticated server sequence gaps.
		if c.fecRecv != nil {
			if rep := c.fecRecv.ObserveFrame(fr.Seq, fr.FrameType, now); rep != nil {
				dst := c.currentServerAddr()
				_ = c.sendEncodedOne(dst, func() ([]byte, error) {
					return c.codec.EncodeFrame(plainudp.DirClientToServer, c.sessionID, rep, now)
				})
			}
		}

		switch fr.FrameType {
		case plainudp.FrameSessionSync:
			if ackInfo, ok := plainudp.ParseSessionSyncFrame(fr.Body); ok {
				c.sizingMu.RLock()
				curMax := c.sizingCfg.MaxWire
				curWin := c.sizingCfg.Window
				c.sizingMu.RUnlock()
				if ackInfo.MaxWire == curMax && ackInfo.Window == curWin {
					c.syncRemaining.Store(0)
				}
			}
			continue
		case plainudp.FrameLossReport:
			if c.fecSend != nil {
				if obs, lost, mb, ok := plainudp.ParseLossReportFrame(fr.Body); ok {
					c.fecSend.OnLossReport(obs, lost, mb, now)
				}
			}
			continue
		case plainudp.FrameHARQNack:
			if c.fecSend != nil {
				if genID, missing, ok := plainudp.ParseHARQNackFrame(fr.Body); ok {
					c.sizingMu.RLock()
					cfg := c.sizingCfg
					c.sizingMu.RUnlock()
					dst := c.currentServerAddr()
					for _, rf := range c.fecSend.HandleHARQNack(genID, missing, now) {
						_ = c.sendEncoded(dst, func() ([][]byte, error) {
							return c.codec.EncodeFECFrameShaped(plainudp.DirClientToServer, c.sessionID, rf, now, cfg)
						})
					}
				}
			}
			continue
		case plainudp.FrameFECData, plainudp.FrameFECRepair:
			if firstTarget, firstPayload, ok := c.handleFECFrame(fr.Body, fr.FrameType == plainudp.FrameFECRepair, now); ok {
				return copy(p, firstPayload), parseUDPAddr(firstTarget), nil
			}
			continue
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
					if rtt := time.Duration(now.UnixNano() - cSend); rtt > 0 {
						c.updateRTT(rtt, true)
					}
					if migrated, next := c.pathSel.RecordProbePong(pathID, cSend, sRecv, now.UnixNano(), now); migrated && next.Addr != nil {
						oldAddr := c.currentServerAddr()
						c.setServerAddr(next.Addr)
						c.onPathMigrated(oldAddr, next.Addr)
					}
				}
			}
			continue
		case plainudp.FrameFrag:
			assembled, complete, rerr := c.reasm.Push(fr.SessionID, fr.Body, now)
			if rerr != nil || !complete {
				continue
			}
			if len(assembled) > 0 && (assembled[0] == plainudp.FrameFECData || assembled[0] == plainudp.FrameFECRepair) {
				if firstTarget, firstPayload, ok := c.handleFECFrame(assembled, assembled[0] == plainudp.FrameFECRepair, now); ok {
					return copy(p, firstPayload), parseUDPAddr(firstTarget), nil
				}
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
	c.maybeRetrySessionSync(dst, now, true)

	c.sizingMu.RLock()
	cfg := c.sizingCfg
	c.sizingMu.RUnlock()

	if c.fecSend != nil && c.fecSend.Active() {
		inner, ierr := plainudp.EncodeInnerBody(address, p)
		if ierr == nil {
			pieces, serr := c.codec.SplitInnerBodyForFEC(inner, cfg)
			if serr == nil && len(pieces) > 0 {
				usedAny := false
				for idx, piece := range pieces {
					dataFrame, repairFrames, usedFEC := c.fecSend.WrapData(piece, now)
					if !usedFEC {
						if idx == 0 {
							break
						}
						if err := c.sendEncoded(dst, func() ([][]byte, error) {
							return c.codec.EncodeFECFrameShaped(plainudp.DirClientToServer, c.sessionID, piece, now, cfg)
						}); err != nil {
							return 0, err
						}
						continue
					}
					usedAny = true
					if err := c.sendEncoded(dst, func() ([][]byte, error) {
						return c.codec.EncodeFECFrameShaped(plainudp.DirClientToServer, c.sessionID, dataFrame, now, cfg)
					}); err != nil {
						return 0, err
					}
					for _, rf := range repairFrames {
						_ = c.sendEncoded(dst, func() ([][]byte, error) {
							return c.codec.EncodeFECFrameShaped(plainudp.DirClientToServer, c.sessionID, rf, now, cfg)
						})
					}
				}
				if usedAny {
					return len(p), nil
				}
			}
		}
	}

	if cfg.Window.Active() || c.opts.Calibrate || c.opts.QUICLook {
		if err := c.sendEncoded(dst, func() ([][]byte, error) {
			return c.codec.EncodePacketShaped(plainudp.DirClientToServer, c.sessionID, address, p, now, cfg)
		}); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if err := c.sendEncodedOne(dst, func() ([]byte, error) {
		return c.codec.EncodePacket(nil, plainudp.DirClientToServer, c.sessionID, address, p, now)
	}); err != nil {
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
