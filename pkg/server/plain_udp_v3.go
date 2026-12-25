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
	altCodec  *plainudp.Codec
	activeMu  sync.RWMutex
	active    *plainudp.Codec
	pn        atomic.Uint32
}

type sessionWireMode struct {
	codec *plainudp.Codec
	qs    *quicLookSession
}

// NewPlainUDPCodecWithOptions creates a dual-stack PlainUDPCodec that accepts
// both Wire v2 (XChaCha20-Poly1305) and Wire v3 (VAES AES-256-GCM, QUIC Look,
// Drop-Window calibration, PathPong, fragmentation) simultaneously on the same
// port, replying to each session with the exact cipher and framing it used.
func NewPlainUDPCodecWithOptions(psk []byte, serverID string, opts PlainUDPV3Options) (*PlainUDPCodec, error) {
	var primary, secondary *plainudp.Codec
	var err error
	if strings.EqualFold(strings.TrimSpace(opts.Cipher), "aes-256-gcm") {
		primary, err = plainudp.NewCodecAES256GCM(psk, serverID)
		if err == nil {
			secondary, err = plainudp.NewCodec(psk, serverID)
		}
	} else {
		primary, err = plainudp.NewCodec(psk, serverID)
		if err == nil {
			secondary, err = plainudp.NewCodecAES256GCM(psk, serverID)
		}
	}
	if err != nil {
		return nil, err
	}
	return &PlainUDPCodec{
		codec:            primary,
		altCodec:         secondary,
		rawPSK:           append([]byte(nil), psk...),
		serverID:         serverID,
		opts:             opts,
		reasm:            plainudp.NewFragReassembler(2*time.Second, 512),
		namespace:        UDPReplayNamespace(psk, serverID),
		resourceIdentity: UDPResourceIdentity(psk),
		quicSessions:     make(map[[8]byte]*quicLookSession),
	}, nil
}

func (c *PlainUDPCodec) tryDecodeWithDualCipher(raw []byte, primary, alt *plainudp.Codec, now time.Time) (*plainudp.DecodedFrame, *plainudp.Codec, error) {
	fr, err := primary.DecodeRawFrame(raw, plainudp.DirClientToServer, now)
	if err == nil {
		return &fr, primary, nil
	}
	if alt != nil {
		if frAlt, errAlt := alt.DecodeRawFrame(raw, plainudp.DirClientToServer, now); errAlt == nil {
			return &frAlt, alt, nil
		}
	}
	return nil, nil, err
}

func (c *PlainUDPCodec) recordSessionMode(sessionID uint64, codec *plainudp.Codec, qs *quicLookSession) {
	if codec == nil {
		return
	}
	if qs != nil {
		qs.activeMu.Lock()
		qs.active = codec
		qs.activeMu.Unlock()
	}
	c.sessionModes.Store(sessionID, &sessionWireMode{codec: codec, qs: qs})
}

// HandleClientWireV3 processes one raw client UDP packet (dual-stack: accepts
// Wire v2 XChaCha20-Poly1305, Wire v3 VAES AES-256-GCM, padded/fragmented data,
// CalibProbe, PathProbe, and QUIC Look packets simultaneously).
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
	var fr *plainudp.DecodedFrame
	var activeCodec *plainudp.Codec
	var derr error

	// 1. Try QUIC Look Long Header handshake if the packet looks like a QUIC Initial.
	if len(c.rawPSK) > 0 && plainudp.IsQUICLongHeader(packet) {
		if res, herr := plainudp.AcceptQUICLookInitial(c.rawPSK, packet, now); herr == nil {
			var scPrimary, scAlt *plainudp.Codec
			if strings.EqualFold(strings.TrimSpace(c.opts.Cipher), "aes-256-gcm") {
				scPrimary, herr = plainudp.NewCodecAES256GCM(res.HybridPSK[:], c.serverID)
				if herr == nil {
					scAlt, herr = plainudp.NewCodec(res.HybridPSK[:], c.serverID)
				}
			} else {
				scPrimary, herr = plainudp.NewCodec(res.HybridPSK[:], c.serverID)
				if herr == nil {
					scAlt, herr = plainudp.NewCodecAES256GCM(res.HybridPSK[:], c.serverID)
				}
			}
			if herr != nil {
				return nil, false, 0, "", nil, 0, 0, herr
			}
			cid := plainudp.DeriveRouteCID(res.HybridPSK[:], res.SessionID)
			qs := &quicLookSession{sessionID: res.SessionID, cid: cid, codec: scPrimary, altCodec: scAlt, active: scPrimary}
			c.quicMu.Lock()
			if c.quicSessions == nil {
				c.quicSessions = make(map[[8]byte]*quicLookSession)
			}
			if len(c.quicSessions) >= 16384 {
				c.quicSessions = make(map[[8]byte]*quicLookSession)
			}
			c.quicSessions[cid] = qs
			c.quicMu.Unlock()
			c.recordSessionMode(res.SessionID, scPrimary, qs)
			return res.ResponsePacket, true, res.SessionID, "", nil, 0, 0, nil
		}
	}

	// 2. Try QUIC Look Short Header if CID matches an authenticated session.
	if cid, inner, uerr := plainudp.UnwrapQUICShortHeader(packet); uerr == nil {
		c.quicMu.RLock()
		candQS := c.quicSessions[cid]
		c.quicMu.RUnlock()
		if candQS != nil {
			if qfr, qc, qerr := c.tryDecodeWithDualCipher(inner, candQS.codec, candQS.altCodec, now); qerr == nil {
				fr = qfr
				activeCodec = qc
				activeQS = candQS
				outerOverhead = plainudp.QUICShortHeaderSize
			}
		}
	}

	// 3. Fallback to raw Wire v2 / Wire v3 frame with dual-cipher detection (AES-256-GCM <-> XChaCha20).
	if fr == nil {
		fr, activeCodec, derr = c.tryDecodeWithDualCipher(packet, c.codec, c.altCodec, now)
		if derr != nil {
			return nil, false, 0, "", nil, 0, 0, derr
		}
	}

	c.recordSessionMode(fr.SessionID, activeCodec, activeQS)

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

// EncodeServerPacketForSession encrypts a response using the exact cipher and
// QUIC-Look framing negotiated/observed for that sessionID.
func (c *PlainUDPCodec) EncodeServerPacketForSession(sessionID uint64, targetAddr string, payload []byte, now time.Time) ([]byte, error) {
	if v, ok := c.sessionModes.Load(sessionID); ok {
		mode := v.(*sessionWireMode)
		if mode != nil && mode.codec != nil {
			raw, err := mode.codec.EncodePacket(nil, plainudp.DirServerToClient, sessionID, targetAddr, payload, now)
			if err != nil {
				return nil, err
			}
			if mode.qs != nil {
				pn := uint16(mode.qs.pn.Add(1))
				return plainudp.WrapQUICShortHeader(nil, mode.qs.cid, pn, raw), nil
			}
			return raw, nil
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
