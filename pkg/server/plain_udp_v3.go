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

type sessionEncoder struct {
	source *plainudp.Codec
	codec  *plainudp.Codec
	qs     *quicLookSession
}

type sessionWireMode struct {
	sendSeq       atomic.Uint64
	encoder       atomic.Pointer[sessionEncoder]
	fecSend       *plainudp.FECSender
	fecRecv       *plainudp.FECReceiver
	seenV3        atomic.Bool
	hasPeerSizing atomic.Bool
	sizingMu      sync.RWMutex
	sizingCfg     plainudp.SizingConfig
	lastSyncSeq   uint64
	pendMu        sync.Mutex
	replies       [][]byte
	recovered     []recoveredDatagram
}

func (mode *sessionWireMode) sizingConfig(enc *sessionEncoder) plainudp.SizingConfig {
	outer := 0
	if enc != nil && enc.qs != nil {
		outer = plainudp.QUICShortHeaderSize
	}
	if mode == nil {
		return plainudp.SizingConfig{MaxWire: 1452, OuterOverhead: outer, Policy: plainudp.PolicyAuto}
	}
	mode.sizingMu.RLock()
	cfg := mode.sizingCfg
	mode.sizingMu.RUnlock()
	if cfg.MaxWire <= 0 {
		cfg.MaxWire = 1452
	}
	cfg.OuterOverhead = outer
	return cfg
}

func (mode *sessionWireMode) applySessionSync(seq uint64, info plainudp.SessionSyncInfo) bool {
	if mode == nil {
		return false
	}
	mode.sizingMu.Lock()
	if seq > 0 && seq <= mode.lastSyncSeq {
		mode.sizingMu.Unlock()
		return false
	}
	mode.lastSyncSeq = seq
	if info.MaxWire >= 256 {
		mw := info.MaxWire
		if mw > 1472 {
			mw = 1472
		}
		mode.sizingCfg.MaxWire = mw
	} else if mode.sizingCfg.MaxWire <= 0 {
		mode.sizingCfg.MaxWire = 1452
	}
	mode.sizingCfg.Window = info.Window
	if info.Flags&plainudp.SessionSyncFlagPolicySplit != 0 {
		mode.sizingCfg.Policy = plainudp.PolicySplit
	} else {
		mode.sizingCfg.Policy = plainudp.PolicyAuto
	}
	mode.sizingMu.Unlock()
	mode.hasPeerSizing.Store(true)

	if info.RTT > 0 {
		if mode.fecSend != nil {
			mode.fecSend.SetRTT(info.RTT)
		}
		if mode.fecRecv != nil {
			mode.fecRecv.SetRTT(info.RTT)
		}
	}
	return true
}

// A shared server codec serves many sessions. Its global sequence would
// make traffic for other clients look like loss on this session. Keep the
// same counter across codec changes, including the first negotiated reply.
func (mode *sessionWireMode) bindEncoder(codec *plainudp.Codec, qs *quicLookSession) *sessionEncoder {
	if enc := mode.encoder.Load(); enc != nil && enc.source == codec && enc.qs == qs {
		return enc
	}
	enc := &sessionEncoder{source: codec, codec: codec.WithSendSequence(&mode.sendSeq), qs: qs}
	mode.encoder.Store(enc)
	return enc
}

type recoveredDatagram struct {
	targetAddr string
	payload    []byte
	timestamp  uint64
	seq        uint64
}

func (c *PlainUDPCodec) fecModeFromOpts() plainudp.FECMode {
	switch strings.ToLower(strings.TrimSpace(c.opts.FECMode)) {
	case "off":
		return plainudp.FECModeOff
	case "on":
		return plainudp.FECModeOn
	default:
		return plainudp.FECModeAuto
	}
}

func (c *PlainUDPCodec) harqEnabledFromOpts() bool {
	if strings.EqualFold(strings.TrimSpace(c.opts.FECMode), "off") {
		return false
	}
	// Dual-stack default: when zero-value PlainUDPV3Options is used (no v3
	// options specified explicitly), preserve default-on HARQ behavior in v3.
	// Once any v3 option is explicitly set, honor opts.HARQ strictly.
	if c.opts.FECMode == "" && !c.opts.HARQ && !c.opts.Calibrate && !c.opts.QUICLook && c.opts.Cipher == "" {
		return true
	}
	return c.opts.HARQ
}

func (c *PlainUDPCodec) getOrCreateSessionMode(sessionID uint64, codec *plainudp.Codec, qs *quicLookSession) *sessionWireMode {
	if v, ok := c.sessionModes.Load(sessionID); ok {
		mode := v.(*sessionWireMode)
		mode.bindEncoder(codec, qs)
		return mode
	}
	harq := c.harqEnabledFromOpts()
	ctrl := plainudp.NewAutoFECController(plainudp.AutoFECConfig{
		Mode:       c.fecModeFromOpts(),
		EnableHARQ: harq,
	})
	mode := &sessionWireMode{
		fecSend: plainudp.NewFECSender(ctrl),
		fecRecv: plainudp.NewFECReceiver(harq),
	}
	mode.bindEncoder(codec, qs)
	actual, loaded := c.sessionModes.LoadOrStore(sessionID, mode)
	if loaded {
		actual.(*sessionWireMode).bindEncoder(codec, qs)
	}
	return actual.(*sessionWireMode)
}

func (c *PlainUDPCodec) encodeSessionFrame(sessionID uint64, mode *sessionWireMode, innerBody []byte, now time.Time) ([]byte, error) {
	if mode == nil {
		return nil, plainudp.ErrDecryptionFailed
	}
	enc := mode.encoder.Load()
	if enc == nil {
		return nil, plainudp.ErrDecryptionFailed
	}
	raw, err := enc.codec.EncodeFrame(plainudp.DirServerToClient, sessionID, innerBody, now)
	if err != nil {
		return nil, err
	}
	if enc.qs != nil {
		pn := uint16(enc.qs.pn.Add(1))
		return plainudp.WrapQUICShortHeader(nil, enc.qs.cid, pn, raw), nil
	}
	return raw, nil
}

func (c *PlainUDPCodec) encodeSessionFECFrame(sessionID uint64, mode *sessionWireMode, fecFrame []byte, now time.Time) ([][]byte, error) {
	if mode == nil {
		return nil, plainudp.ErrDecryptionFailed
	}
	enc := mode.encoder.Load()
	if enc == nil {
		return nil, plainudp.ErrDecryptionFailed
	}
	raws, err := enc.codec.EncodeFECFrameShaped(plainudp.DirServerToClient, sessionID, fecFrame, now, mode.sizingConfig(enc))
	if err != nil {
		return nil, err
	}
	if enc.qs != nil {
		for i, raw := range raws {
			pn := uint16(enc.qs.pn.Add(1))
			raws[i] = plainudp.WrapQUICShortHeader(nil, enc.qs.cid, pn, raw)
		}
	}
	return raws, nil
}

// DrainSessionReplies returns and clears queued extra wire replies (e.g. from
// HARQ NACK rounds or loss reports) produced for sessionID.
func (c *PlainUDPCodec) DrainSessionReplies(sessionID uint64) [][]byte {
	v, ok := c.sessionModes.Load(sessionID)
	if !ok {
		return nil
	}
	mode := v.(*sessionWireMode)
	mode.pendMu.Lock()
	defer mode.pendMu.Unlock()
	if len(mode.replies) == 0 {
		return nil
	}
	out := mode.replies
	mode.replies = nil
	return out
}

// DrainSessionRecovered returns and clears any extra datagrams recovered by
// GF(256) FEC decoding for sessionID.
func (c *PlainUDPCodec) DrainSessionRecovered(sessionID uint64) (targets []string, payloads [][]byte) {
	v, ok := c.sessionModes.Load(sessionID)
	if !ok {
		return nil, nil
	}
	mode := v.(*sessionWireMode)
	mode.pendMu.Lock()
	defer mode.pendMu.Unlock()
	if len(mode.recovered) == 0 {
		return nil, nil
	}
	recs := mode.recovered
	mode.recovered = nil
	targets = make([]string, len(recs))
	payloads = make([][]byte, len(recs))
	for i, r := range recs {
		targets[i] = r.targetAddr
		payloads[i] = r.payload
	}
	return targets, payloads
}

// FlushIdleFECForSession seals any partially filled FEC generation and emits
// pending bounded HARQ NACKs for one specific v3 sessionID.
func (c *PlainUDPCodec) FlushIdleFECForSession(sid uint64, now time.Time) [][]byte {
	v, ok := c.sessionModes.Load(sid)
	if !ok {
		return nil
	}
	mode := v.(*sessionWireMode)
	if !mode.seenV3.Load() {
		return nil
	}
	var pkts [][]byte
	if mode.fecSend != nil {
		for _, f := range mode.fecSend.FlushIdle(now, 12*time.Millisecond) {
			if wires, err := c.encodeSessionFECFrame(sid, mode, f, now); err == nil {
				pkts = append(pkts, wires...)
			}
		}
	}
	if mode.fecRecv != nil {
		for _, f := range mode.fecRecv.PendingHARQNacks(now) {
			if wire, err := c.encodeSessionFrame(sid, mode, f, now); err == nil {
				pkts = append(pkts, wire)
			}
		}
	}
	return pkts
}

// FlushIdleFEC seals any partially filled FEC generation and emits pending
// bounded HARQ NACKs across active v3 sessions.
func (c *PlainUDPCodec) FlushIdleFEC(now time.Time) map[uint64][][]byte {
	var out map[uint64][][]byte
	c.sessionModes.Range(func(k, v any) bool {
		sid := k.(uint64)
		mode := v.(*sessionWireMode)
		if !mode.seenV3.Load() {
			return true
		}
		var pkts [][]byte
		if mode.fecSend != nil {
			for _, f := range mode.fecSend.FlushIdle(now, 12*time.Millisecond) {
				if wires, err := c.encodeSessionFECFrame(sid, mode, f, now); err == nil {
					pkts = append(pkts, wires...)
				}
			}
		}
		if mode.fecRecv != nil {
			for _, f := range mode.fecRecv.PendingHARQNacks(now) {
				if wire, err := c.encodeSessionFrame(sid, mode, f, now); err == nil {
					pkts = append(pkts, wire)
				}
			}
		}
		if len(pkts) > 0 {
			if out == nil {
				out = make(map[uint64][][]byte)
			}
			out[sid] = pkts
		}
		return true
	})
	return out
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

func (c *PlainUDPCodec) recordSessionMode(sessionID uint64, codec *plainudp.Codec, qs *quicLookSession) *sessionWireMode {
	if codec == nil {
		return nil
	}
	if qs != nil {
		qs.activeMu.Lock()
		qs.active = codec
		qs.activeMu.Unlock()
	}
	return c.getOrCreateSessionMode(sessionID, codec, qs)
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

	mode := c.recordSessionMode(fr.SessionID, activeCodec, activeQS)

	wrapReply := func(r []byte) []byte {
		if activeQS != nil && len(r) > 0 {
			pn := uint16(activeQS.pn.Add(1))
			return plainudp.WrapQUICShortHeader(nil, activeQS.cid, pn, r)
		}
		return r
	}

	// Mark peer as Wire v3-capable as soon as any v3-exclusive transport
	// (QUIC-Look or AES-256-GCM) or v3 inner frame arrives (so legacy v2
	// XChaCha20 clients never receive FrameLossReport or FEC frames).
	if mode != nil && (activeQS != nil || (activeCodec != nil && strings.HasPrefix(activeCodec.ActiveCipher(), "aes-256-gcm"))) {
		mode.seenV3.Store(true)
	}
	switch fr.FrameType {
	case plainudp.FramePaddedData, plainudp.FrameFrag, plainudp.FrameCalibProbe, plainudp.FramePathProbe,
		plainudp.FrameFECData, plainudp.FrameFECRepair, plainudp.FrameHARQNack, plainudp.FrameLossReport,
		plainudp.FrameSessionSync:
		if mode != nil {
			mode.seenV3.Store(true)
		}
	}

	// Queue sequence-gap loss report for v3 peers (zero overhead for legacy v2).
	var pendingReport []byte
	if mode != nil && mode.seenV3.Load() && mode.fecRecv != nil {
		if rep := mode.fecRecv.ObserveFrame(fr.Seq, fr.FrameType, now); rep != nil {
			if wire, rerr := c.encodeSessionFrame(fr.SessionID, mode, rep, now); rerr == nil {
				pendingReport = wire
			}
		}
	}
	enqueueReply := func(wire []byte) {
		if len(wire) == 0 || mode == nil {
			return
		}
		mode.pendMu.Lock()
		if len(mode.replies) < 64 {
			mode.replies = append(mode.replies, wire)
		}
		mode.pendMu.Unlock()
	}

	switch fr.FrameType {
	case plainudp.FrameCalibProbe:
		if pendingReport != nil {
			enqueueReply(pendingReport)
		}
		r, rerr := activeCodec.WithSendSequence(&mode.sendSeq).EncodeCalibReply(fr.SessionID, fr.Body, outerOverhead, now)
		if rerr != nil {
			return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, rerr
		}
		return wrapReply(r), true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil

	case plainudp.FramePathProbe:
		if pendingReport != nil {
			enqueueReply(pendingReport)
		}
		r, rerr := activeCodec.WithSendSequence(&mode.sendSeq).EncodePathPong(fr.SessionID, fr.Body, now.UnixNano(), now)
		if rerr != nil {
			return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, rerr
		}
		return wrapReply(r), true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil

	case plainudp.FrameLossReport:
		if mode != nil && mode.fecSend != nil {
			if obs, lost, mb, ok := plainudp.ParseLossReportFrame(fr.Body); ok {
				mode.fecSend.OnLossReport(obs, lost, mb, now)
			}
		}
		return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil

	case plainudp.FrameSessionSync:
		if mode != nil {
			if info, ok := plainudp.ParseSessionSyncFrame(fr.Body); ok {
				if mode.applySessionSync(fr.Seq, info) {
					if enc := mode.encoder.Load(); enc != nil {
						ackBody := plainudp.EncodeSessionSyncFrame(info)
						if rawAck, aerr := enc.codec.EncodeControlFrameShaped(plainudp.DirServerToClient, fr.SessionID, ackBody, now, mode.sizingConfig(enc)); aerr == nil {
							if pendingReport != nil {
								enqueueReply(pendingReport)
							}
							if enc.qs != nil {
								pn := uint16(enc.qs.pn.Add(1))
								rawAck = plainudp.WrapQUICShortHeader(nil, enc.qs.cid, pn, rawAck)
							}
							return rawAck, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil
						}
					}
				}
			}
		}
		return pendingReport, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil

	case plainudp.FrameHARQNack:
		if mode != nil && mode.fecSend != nil {
			if genID, missing, ok := plainudp.ParseHARQNackFrame(fr.Body); ok {
				repairs := mode.fecSend.HandleHARQNack(genID, missing, now)
				var first []byte
				for _, rf := range repairs {
					wires, werr := c.encodeSessionFECFrame(fr.SessionID, mode, rf, now)
					if werr != nil {
						continue
					}
					for _, wire := range wires {
						if first == nil {
							first = wire
						} else {
							enqueueReply(wire)
						}
					}
				}
				return first, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil
			}
		}
		return nil, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil

	case plainudp.FrameFECData, plainudp.FrameFECRepair:
		return c.handleFECFrameV3(fr, mode, pendingReport, fr.Body, fr.FrameType == plainudp.FrameFECRepair, now)

	case plainudp.FrameFrag:
		if c.reasm == nil {
			c.reasm = plainudp.NewFragReassembler(2*time.Second, 512)
		}
		assembled, complete, rerr := c.reasm.Push(fr.SessionID, fr.Body, now)
		if rerr != nil || !complete {
			return pendingReport, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, rerr
		}
		if len(assembled) > 0 && (assembled[0] == plainudp.FrameFECData || assembled[0] == plainudp.FrameFECRepair) {
			return c.handleFECFrameV3(fr, mode, pendingReport, assembled, assembled[0] == plainudp.FrameFECRepair, now)
		}
		tAddr, pLoad, ierr := plainudp.DecodeInnerBody(assembled)
		if ierr != nil {
			return pendingReport, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, ierr
		}
		return pendingReport, false, fr.SessionID, tAddr, pLoad, fr.Timestamp, fr.Seq, nil

	default:
		tAddr, pLoad, ierr := plainudp.DecodeInnerBody(fr.Body)
		if ierr != nil {
			return pendingReport, false, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, ierr
		}
		return pendingReport, false, fr.SessionID, tAddr, pLoad, fr.Timestamp, fr.Seq, nil
	}
}

func (c *PlainUDPCodec) handleFECFrameV3(
	fr *plainudp.DecodedFrame,
	mode *sessionWireMode,
	pendingReport []byte,
	body []byte,
	isRepair bool,
	now time.Time,
) (
	reply []byte,
	handled bool,
	sessionID uint64,
	targetAddr string,
	payload []byte,
	timestamp uint64,
	seq uint64,
	err error,
) {
	sym, serr := plainudp.ParseFECFrame(body)
	if serr != nil {
		return pendingReport, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, serr
	}
	deliveries, derr := mode.fecRecv.PushSymbol(sym, isRepair, now)
	if derr != nil || len(deliveries) == 0 {
		return pendingReport, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil
	}
	var firstTarget string
	var firstPayload []byte
	hasFirst := false
	for _, item := range deliveries {
		if len(item) > 0 && item[0] == plainudp.FrameFrag {
			if c.reasm == nil {
				c.reasm = plainudp.NewFragReassembler(2*time.Second, 512)
			}
			assembled, complete, rerr := c.reasm.Push(fr.SessionID, item, now)
			if rerr != nil || !complete {
				continue
			}
			item = assembled
		}
		tAddr, pLoad, ierr := plainudp.DecodeInnerBody(item)
		if ierr != nil {
			continue
		}
		if !hasFirst {
			firstTarget, firstPayload = tAddr, pLoad
			hasFirst = true
		} else {
			mode.pendMu.Lock()
			if len(mode.recovered) < 64 {
				mode.recovered = append(mode.recovered, recoveredDatagram{
					targetAddr: tAddr,
					payload:    pLoad,
					timestamp:  fr.Timestamp,
					seq:        fr.Seq,
				})
			}
			mode.pendMu.Unlock()
		}
	}
	if !hasFirst {
		return pendingReport, true, fr.SessionID, "", nil, fr.Timestamp, fr.Seq, nil
	}
	return pendingReport, false, fr.SessionID, firstTarget, firstPayload, fr.Timestamp, fr.Seq, nil
}

// EncodeServerPacketsForSession encrypts a response (and any GF(256) repair
// packets emitted when the generation seals under active auto-FEC) using the
// exact cipher and QUIC-Look framing negotiated for sessionID.
func (c *PlainUDPCodec) EncodeServerPacketsForSession(sessionID uint64, targetAddr string, payload []byte, now time.Time) ([][]byte, error) {
	if v, ok := c.sessionModes.Load(sessionID); ok {
		mode := v.(*sessionWireMode)
		if enc := mode.encoder.Load(); enc != nil {
			cfg := mode.sizingConfig(enc)
			if mode.seenV3.Load() && mode.fecSend != nil && mode.fecSend.Active() {
				inner, err := plainudp.EncodeInnerBody(targetAddr, payload)
				if err == nil {
					pieces, serr := enc.codec.SplitInnerBodyForFEC(inner, cfg)
					if serr == nil && len(pieces) > 0 {
						var pkts [][]byte
						usedAny := false
						for idx, piece := range pieces {
							dataFrame, repairFrames, usedFEC := mode.fecSend.WrapData(piece, now)
							if !usedFEC {
								if idx == 0 {
									break
								}
								if wires, werr := c.encodeSessionFECFrame(sessionID, mode, piece, now); werr == nil {
									pkts = append(pkts, wires...)
								}
								continue
							}
							usedAny = true
							if wires, werr := c.encodeSessionFECFrame(sessionID, mode, dataFrame, now); werr == nil {
								pkts = append(pkts, wires...)
							}
							for _, rf := range repairFrames {
								if wires, werr := c.encodeSessionFECFrame(sessionID, mode, rf, now); werr == nil {
									pkts = append(pkts, wires...)
								}
							}
						}
						if usedAny && len(pkts) > 0 {
							return pkts, nil
						}
					}
				}
			}
			if mode.seenV3.Load() {
				raws, err := enc.codec.EncodePacketShaped(plainudp.DirServerToClient, sessionID, targetAddr, payload, now, cfg)
				if err != nil {
					return nil, err
				}
				if enc.qs != nil {
					for i, raw := range raws {
						pn := uint16(enc.qs.pn.Add(1))
						raws[i] = plainudp.WrapQUICShortHeader(nil, enc.qs.cid, pn, raw)
					}
				}
				return raws, nil
			}
			raw, err := enc.codec.EncodePacket(nil, plainudp.DirServerToClient, sessionID, targetAddr, payload, now)
			if err != nil {
				return nil, err
			}
			if enc.qs != nil {
				pn := uint16(enc.qs.pn.Add(1))
				return [][]byte{plainudp.WrapQUICShortHeader(nil, enc.qs.cid, pn, raw)}, nil
			}
			return [][]byte{raw}, nil
		}
	}
	pkt, err := c.codec.EncodePacket(nil, plainudp.DirServerToClient, sessionID, targetAddr, payload, now)
	if err != nil {
		return nil, err
	}
	return [][]byte{pkt}, nil
}

// EncodeServerPacketForSession encrypts a response using the exact cipher and
// QUIC-Look framing negotiated/observed for that sessionID.
func (c *PlainUDPCodec) EncodeServerPacketForSession(sessionID uint64, targetAddr string, payload []byte, now time.Time) ([]byte, error) {
	pkts, err := c.EncodeServerPacketsForSession(sessionID, targetAddr, payload, now)
	if err != nil || len(pkts) == 0 {
		return nil, err
	}
	return pkts[0], nil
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
