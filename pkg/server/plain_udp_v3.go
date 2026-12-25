package server

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
)

// PlainUDPV3Options holds optional Wire v3 features for PlainUDPCodec and
// PlainUDPServer. Zero values preserve exact Wire v2 behavior.
type PlainUDPV3Options struct {
	QUICLook   bool
	LookTarget string // real HTTP/3 site host:port for unauthenticated probe fallback (3x anti-amp)
	FECMode    string // "", "auto", "on", "off"
	HARQ       bool
	Calibrate  bool
	Cipher     string // "", "xchacha20-poly1305", "aes-256-gcm"
}

type quicLookSession struct {
	sessionID uint64
	cid       [8]byte
	codec     *plainudp.Codec
	pn        atomic.Uint32
}

// NewPlainUDPCodecWithOptions creates a PlainUDPCodec supporting optional Wire v3
// features (VAES AES-256-GCM, QUIC Look, Drop-Window calibration, PathPong, fragmentation).
func NewPlainUDPCodecWithOptions(psk []byte, serverID string, opts PlainUDPV3Options) (*PlainUDPCodec, error) {
	var c *plainudp.Codec
	var err error
	if strings.EqualFold(strings.TrimSpace(opts.Cipher), "aes-256-gcm") {
		c, err = plainudp.NewCodecAES256GCM(psk, serverID)
	} else {
		c, err = plainudp.NewCodec(psk, serverID)
	}
	if err != nil {
		return nil, err
	}
	return &PlainUDPCodec{
		codec:            c,
		rawPSK:           append([]byte(nil), psk...),
		serverID:         serverID,
		opts:             opts,
		reasm:            plainudp.NewFragReassembler(2*time.Second, 512),
		namespace:        UDPReplayNamespace(psk, serverID),
		resourceIdentity: UDPResourceIdentity(psk),
		quicSessions:     make(map[[8]byte]*quicLookSession),
	}, nil
}

// HandleClientWireV3 processes one raw client UDP packet (supporting Wire v2,
// Wire v3 padded/fragmented data, CalibProbe, PathProbe, and QUIC Look packets).
//
// Returns:
//   - reply: if non-nil, send immediately back to the client (CalibReply / PathPong / QUIC Handshake resp)
//   - handled: true if the packet was a control/handshake/incomplete-fragment frame (do not forward upstream)
//   - sessionID, targetAddr, payload, timestamp, seq: populated when a complete data datagram is ready
func (c *PlainUDPCodec) HandleClientWireV3(packet []byte, now time.Time) (
	reply []byte,
	handled bool,
	sessionID uint64,
	targetAddr string,
	payload []byte,
	timestamp uint64,
	seq uint64,
	err error,
) {
	outerOverhead := 0
	var activeQS *quicLookSession
	activeCodec := c.codec
	raw := packet

	if c.opts.QUICLook {
		outerOverhead = plainudp.QUICShortHeaderSize
		if plainudp.IsQUICLongHeader(packet) {
			res, herr := plainudp.AcceptQUICLookInitial(c.rawPSK, packet, now)
			if herr != nil {
				return nil, false, 0, "", nil, 0, 0, herr
			}
			var sc *plainudp.Codec
			if strings.EqualFold(strings.TrimSpace(c.opts.Cipher), "aes-256-gcm") {
				sc, herr = plainudp.NewCodecAES256GCM(res.HybridPSK[:], c.serverID)
			} else {
				sc, herr = plainudp.NewCodec(res.HybridPSK[:], c.serverID)
			}
			if herr != nil {
				return nil, false, 0, "", nil, 0, 0, herr
			}
			cid := plainudp.DeriveRouteCID(res.HybridPSK[:], res.SessionID)
			c.quicMu.Lock()
			if c.quicSessions == nil {
				c.quicSessions = make(map[[8]byte]*quicLookSession)
			}
			c.quicSessions[cid] = &quicLookSession{sessionID: res.SessionID, cid: cid, codec: sc}
			c.quicMu.Unlock()
			return res.ResponsePacket, true, res.SessionID, "", nil, 0, 0, nil
		}
		cid, inner, uerr := plainudp.UnwrapQUICShortHeader(packet)
		if uerr != nil {
			return nil, false, 0, "", nil, 0, 0, uerr
		}
		c.quicMu.RLock()
		activeQS = c.quicSessions[cid]
		c.quicMu.RUnlock()
		if activeQS == nil {
			return nil, false, 0, "", nil, 0, 0, plainudp.ErrQUICLookAuthFailed
		}
		activeCodec = activeQS.codec
		raw = inner
	}

	fr, derr := activeCodec.DecodeRawFrame(raw, plainudp.DirClientToServer, now)
	if derr != nil {
		return nil, false, 0, "", nil, 0, 0, derr
	}

	wrapReply := func(r []byte) []byte {
		if activeQS != nil && len(r) > 0 {
			pn := uint16(activeQS.pn.Add(1))
			return plainudp.WrapQUICShortHeader(nil, activeQS.cid, pn, r)
		}
		return r
	}

	switch fr.FrameType {
	case plainudp.FrameCalibProbe:
		r, rerr := activeCodec.EncodeCalibReply(fr.SessionID, fr.Body, outerOverhead, now)
		if rerr != nil {
			return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, rerr
		}
		return wrapReply(r), true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil

	case plainudp.FramePathProbe:
		r, rerr := activeCodec.EncodePathPong(fr.SessionID, fr.Body, now.UnixNano(), now)
		if rerr != nil {
			return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, rerr
		}
		return wrapReply(r), true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil

	case plainudp.FrameFrag:
		if c.reasm == nil {
			c.reasm = plainudp.NewFragReassembler(2*time.Second, 512)
		}
		assembled, complete, rerr := c.reasm.Push(fr.SessionID, fr.Body, now)
		if rerr != nil || !complete {
			return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, rerr
		}
		tAddr, pLoad, ierr := plainudp.DecodeInnerBody(assembled)
		if ierr != nil {
			return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, ierr
		}
		return nil, false, fr.SessionID, tAddr, pLoad, fr.Timestamp, fr.Seq, nil

	default:
		tAddr, pLoad, ierr := plainudp.DecodeInnerBody(fr.Body)
		if ierr != nil {
			return nil, false, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, ierr
		}
		return nil, false, fr.SessionID, tAddr, pLoad, fr.Timestamp, fr.Seq, nil
	}
}

// EncodeServerPacketForSession encrypts a response and wraps it with a QUIC
// Short Header when the session authenticated under QUIC Look.
func (c *PlainUDPCodec) EncodeServerPacketForSession(sessionID uint64, targetAddr string, payload []byte, now time.Time) ([]byte, error) {
	if c.opts.QUICLook {
		c.quicMu.RLock()
		var qs *quicLookSession
		for _, cand := range c.quicSessions {
			if cand.sessionID == sessionID {
				qs = cand
				break
			}
		}
		c.quicMu.RUnlock()
		if qs != nil {
			raw, err := qs.codec.EncodePacket(nil, plainudp.DirServerToClient, sessionID, targetAddr, payload, now)
			if err != nil {
				return nil, err
			}
			pn := uint16(qs.pn.Add(1))
			return plainudp.WrapQUICShortHeader(nil, qs.cid, pn, raw), nil
		}
	}
	return c.codec.EncodePacket(nil, plainudp.DirServerToClient, sessionID, targetAddr, payload, now)
}

// NewQUICLookFallback exposes the anti-amplification HTTP/3 site fallback relay
// for embedding servers (e.g. Xray proxy/chitanda).
func NewQUICLookFallback(target string, sendToPeer func(to *net.UDPAddr, data []byte) error) (*plainudp.QUICLookFallbackRelay, error) {
	return plainudp.NewQUICLookFallbackRelay(target, sendToPeer)
}

// ActiveCipher returns the active AEAD cipher name (including vaes512/vaes256 when enabled).
func (c *PlainUDPCodec) ActiveCipher() string {
	if c == nil || c.codec == nil {
		return ""
	}
	return c.codec.ActiveCipher()
}

// ActiveFECKernel returns the SIMD GF(256) kernel active on this CPU.
func ActiveFECKernel() string {
	return plainudp.ActiveFECKernel()
}

// wireV3CodecFields keeps PlainUDPCodec backward-compatible with NewPlainUDPCodec.
type _ = sync.RWMutex
var _ = context.Background
