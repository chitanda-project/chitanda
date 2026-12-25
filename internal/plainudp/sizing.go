package plainudp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Wire v3 inner frame type bytes (high bit set so they are 100% disjoint from
// Wire v2 SOCKS5 ATYP values 0x01 / 0x03 / 0x04).
const (
	FramePaddedData byte = 0x81 // [0x81][2B payloadLen][ATYP+addr+payload][random pad]
	FrameFrag       byte = 0x82 // [0x82][4B fragID][1B idx][1B total][2B chunkLen][chunk][pad]
	FrameCalibProbe byte = 0x83 // [0x83][4B probeID][2B desiredReplyWireLen][pad]
	FrameCalibReply byte = 0x84 // [0x84][4B probeID][pad]
	FrameFECData    byte = 0x85 // [0x85][4B genID][1B symIdx][1B genK][2B bodyLen][body][pad]
	FrameFECRepair  byte = 0x86 // [0x86][4B genID][1B repairIdx][1B genK][2B bodyLen][body][pad]
	FrameHARQNack   byte = 0x87 // [0x87][4B genID][1B missingCount][missingIdxs...]
	FramePathProbe  byte = 0x88 // [0x88][4B probeID][8B sendTimeUnixNano][1B pathIdx][pad]
	FramePathPong   byte = 0x89 // [0x89][4B probeID][8B echoClientSendNano][8B serverRecvNano][1B pathIdx]
)

// SizingPolicy controls how packets falling inside a DropWindow are reshaped.
type SizingPolicy int

const (
	PolicyAuto  SizingPolicy = iota // Pad above window when room below MaxWire; else split.
	PolicyPadUp                     // Always pad above window.
	PolicySplit                     // Always split below window.
)

// DropWindow is an inclusive forbidden wire UDP payload length range [Lo, Hi].
// Zero values (Lo == 0 && Hi == 0) mean no drop window.
type DropWindow struct {
	Lo int
	Hi int
}

// Active reports whether the drop window is non-empty.
func (w DropWindow) Active() bool { return w.Hi >= w.Lo && w.Hi > 0 }

// Contains reports whether wireLen falls inside the drop window.
func (w DropWindow) Contains(wireLen int) bool {
	return w.Active() && wireLen >= w.Lo && wireLen <= w.Hi
}

// SizingConfig governs AEAD-internal padding and app-layer fragmentation.
type SizingConfig struct {
	Window        DropWindow
	MaxWire       int // Max UDP payload size (default 1452)
	OuterOverhead int // Extra bytes added outside AEAD (e.g. QUIC Look short header = 11)
	Policy        SizingPolicy
}

func (s SizingConfig) maxWire() int {
	if s.MaxWire <= 0 {
		return 1452
	}
	return s.MaxWire
}

// wireOverhead is Nonce(24) + InnerHdr(24) + Poly1305Tag(16) = 64 bytes.
const baseAEADWireOverhead = HeaderSize + 24 + 16

// FramePaddedData adds 3 bytes ([0x81][2B len]).
const paddedFrameOverhead = 3

// FrameFrag adds 9 bytes ([0x82][4B fragID][1B idx][1B total][2B chunkLen]).
const fragFrameOverhead = 9

// EncodePacketShaped encodes one application datagram into one or more
// AEAD-encrypted Wire v3 UDP packets guaranteed to avoid cfg.Window and stay
// <= cfg.MaxWire (avoiding IP fragmentation and ISP drop windows).
func (c *Codec) EncodePacketShaped(
	dir Direction,
	sessionID uint64,
	targetAddr string,
	payload []byte,
	now time.Time,
	cfg SizingConfig,
) ([][]byte, error) {
	maxWire := cfg.maxWire()
	outer := cfg.OuterOverhead

	// Build raw inner body: [ATYP+addr][payload] (same inner representation as Wire v2).
	innerBody, err := appendTargetAddress(make([]byte, 0, len(targetAddr)+8+len(payload)), targetAddr)
	if err != nil {
		return nil, err
	}
	innerBody = append(innerBody, payload...)

	// Fast path: if Wire v2 packet fits <= maxWire and avoids drop window, emit v2 directly!
	v2WireLen := outer + baseAEADWireOverhead + len(innerBody)
	if v2WireLen <= maxWire && !cfg.Window.Contains(v2WireLen) {
		pkt, err := c.EncodePacket(nil, dir, sessionID, targetAddr, payload, now)
		if err != nil {
			return nil, err
		}
		return [][]byte{pkt}, nil
	}

	// Try AEAD-internal pad-up if policy allows and padded size fits <= maxWire.
	paddedMinWire := outer + baseAEADWireOverhead + paddedFrameOverhead + len(innerBody)
	if cfg.Policy != PolicySplit && cfg.Window.Contains(v2WireLen) {
		targetWire := cfg.Window.Hi + 1
		if paddedMinWire > targetWire {
			targetWire = paddedMinWire
		}
		if targetWire <= maxWire {
			padLen := targetWire - paddedMinWire
			frameBuf := make([]byte, 0, paddedFrameOverhead+len(innerBody)+padLen)
			frameBuf = append(frameBuf, FramePaddedData, 0, 0)
			binary.BigEndian.PutUint16(frameBuf[1:3], uint16(len(innerBody)))
			frameBuf = append(frameBuf, innerBody...)
			if padLen > 0 {
				padStart := len(frameBuf)
				frameBuf = frameBuf[:padStart+padLen]
				_, _ = rand.Read(frameBuf[padStart:])
			}
			pkt, err := c.encodeRawPlaintext(nil, dir, sessionID, frameBuf, now)
			if err != nil {
				return nil, err
			}
			return [][]byte{pkt}, nil
		}
		if cfg.Policy == PolicyPadUp {
			return nil, fmt.Errorf("plainudp: cannot pad %dB above window %d..%d within MaxWire %d", v2WireLen, cfg.Window.Lo, cfg.Window.Hi, maxWire)
		}
	}

	// Split path: fragment innerBody so every resulting wire packet <= maxWire
	// and avoids cfg.Window (either strictly below Window.Lo or padded above Window.Hi).
	return c.encodeFragmented(dir, sessionID, innerBody, now, cfg)
}

func (c *Codec) encodeFragmented(
	dir Direction,
	sessionID uint64,
	innerBody []byte,
	now time.Time,
	cfg SizingConfig,
) ([][]byte, error) {
	maxWire := cfg.maxWire()
	outer := cfg.OuterOverhead
	maxChunk := maxWire - outer - baseAEADWireOverhead - fragFrameOverhead
	if cfg.Window.Active() && (cfg.Policy == PolicySplit || cfg.Window.Hi >= maxWire) {
		belowMax := cfg.Window.Lo - 1 - outer - baseAEADWireOverhead - fragFrameOverhead
		if belowMax > 0 && belowMax < maxChunk {
			maxChunk = belowMax
		}
	}
	if maxChunk < 32 {
		return nil, fmt.Errorf("plainudp: effective max fragment chunk %d too small", maxChunk)
	}
	total := (len(innerBody) + maxChunk - 1) / maxChunk
	if total == 0 {
		total = 1
	}
	if total > 255 {
		return nil, fmt.Errorf("plainudp: datagram requires %d fragments (max 255)", total)
	}

	fragID := c.nextFragID()
	out := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * maxChunk
		end := min(start+maxChunk, len(innerBody))
		chunk := innerBody[start:end]

		wireLen := outer + baseAEADWireOverhead + fragFrameOverhead + len(chunk)
		padLen := 0
		if cfg.Window.Contains(wireLen) {
			if cfg.Window.Hi+1 <= maxWire {
				padLen = (cfg.Window.Hi + 1) - wireLen
			} else {
				return nil, fmt.Errorf("plainudp: fragment %d/%d wire size %d trapped in window %d..%d", i+1, total, wireLen, cfg.Window.Lo, cfg.Window.Hi)
			}
		}

		frameBuf := make([]byte, fragFrameOverhead+len(chunk)+padLen)
		frameBuf[0] = FrameFrag
		binary.BigEndian.PutUint32(frameBuf[1:5], fragID)
		frameBuf[5] = byte(i)
		frameBuf[6] = byte(total)
		binary.BigEndian.PutUint16(frameBuf[7:9], uint16(len(chunk)))
		copy(frameBuf[fragFrameOverhead:], chunk)
		if padLen > 0 {
			_, _ = rand.Read(frameBuf[fragFrameOverhead+len(chunk):])
		}
		pkt, err := c.encodeRawPlaintext(nil, dir, sessionID, frameBuf, now)
		if err != nil {
			return nil, err
		}
		out = append(out, pkt)
	}
	return out, nil
}

// MaxFECSourceLen returns the largest inner body length whose FrameFECData and
// FrameFECRepair packets fit within cfg.MaxWire (and below cfg.Window.Lo when
// padding above cfg.Window is disallowed or impossible).
func MaxFECSourceLen(cfg SizingConfig) int {
	limitWire := cfg.maxWire()
	if cfg.Window.Active() && (cfg.Policy == PolicySplit || cfg.Window.Hi >= limitWire) {
		below := cfg.Window.Lo - 1
		if below > 0 && below < limitWire {
			limitWire = below
		}
	}
	// Repair symbols carry a 2-byte source length prefix inside GF(256) blocks.
	return limitWire - cfg.OuterOverhead - baseAEADWireOverhead - fecRepairHdrLen - 2
}

// SplitInnerBodyForFEC splits innerBody into MTU-safe FrameFrag inner frames
// before FEC encoding whenever innerBody exceeds MaxFECSourceLen(cfg).
// Normal-sized payloads are returned unchanged as a single-element slice so
// wire format remains 100% compatible with peers without nested fragmentation.
func (c *Codec) SplitInnerBodyForFEC(innerBody []byte, cfg SizingConfig) ([][]byte, error) {
	maxSource := MaxFECSourceLen(cfg)
	if len(innerBody) <= maxSource {
		return [][]byte{innerBody}, nil
	}
	maxChunk := maxSource - fragFrameOverhead
	if maxChunk < 32 {
		return nil, fmt.Errorf("plainudp: effective FEC fragment chunk %d too small", maxChunk)
	}
	total := (len(innerBody) + maxChunk - 1) / maxChunk
	if total > 255 {
		return nil, fmt.Errorf("plainudp: FEC datagram requires %d fragments (max 255)", total)
	}
	fragID := c.nextFragID()
	out := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * maxChunk
		end := min(start+maxChunk, len(innerBody))
		chunk := innerBody[start:end]
		frameBuf := make([]byte, fragFrameOverhead+len(chunk))
		frameBuf[0] = FrameFrag
		binary.BigEndian.PutUint32(frameBuf[1:5], fragID)
		frameBuf[5] = byte(i)
		frameBuf[6] = byte(total)
		binary.BigEndian.PutUint16(frameBuf[7:9], uint16(len(chunk)))
		copy(frameBuf[fragFrameOverhead:], chunk)
		out = append(out, frameBuf)
	}
	return out, nil
}

// EncodeFECFrameShaped encrypts a FrameFECData or FrameFECRepair body while
// honoring cfg.MaxWire and cfg.Window. When a packet falls inside cfg.Window
// and fits <= cfg.MaxWire after padding, it appends random trailing pad bytes
// directly to the FEC frame (transparently stripped by ParseFECFrame via bodyLen).
// Otherwise, if it exceeds cfg.MaxWire or cannot be padded above cfg.Window,
// it falls back to FrameFrag fragmentation.
func (c *Codec) EncodeFECFrameShaped(
	dir Direction,
	sessionID uint64,
	fecFrame []byte,
	now time.Time,
	cfg SizingConfig,
) ([][]byte, error) {
	maxWire := cfg.maxWire()
	outer := cfg.OuterOverhead
	wireLen := outer + baseAEADWireOverhead + len(fecFrame)

	if wireLen <= maxWire && !cfg.Window.Contains(wireLen) {
		pkt, err := c.encodeRawPlaintext(nil, dir, sessionID, fecFrame, now)
		if err != nil {
			return nil, err
		}
		return [][]byte{pkt}, nil
	}

	if len(fecFrame) >= fecDataHdrLen &&
		(fecFrame[0] == FrameFECData || fecFrame[0] == FrameFECRepair) &&
		cfg.Policy != PolicySplit &&
		cfg.Window.Contains(wireLen) &&
		cfg.Window.Hi+1 <= maxWire {
		padLen := (cfg.Window.Hi + 1) - wireLen
		padded := make([]byte, len(fecFrame)+padLen)
		copy(padded, fecFrame)
		_, _ = rand.Read(padded[len(fecFrame):])
		pkt, err := c.encodeRawPlaintext(nil, dir, sessionID, padded, now)
		if err != nil {
			return nil, err
		}
		return [][]byte{pkt}, nil
	}

	return c.encodeFragmented(dir, sessionID, fecFrame, now, cfg)
}

// EncodeControlFrameShaped encrypts a fixed-header Wire v3 control frame (such
// as FrameSessionSync) while avoiding cfg.Window via trailing random padding
// when room remains below cfg.MaxWire.
func (c *Codec) EncodeControlFrameShaped(
	dir Direction,
	sessionID uint64,
	ctrlFrame []byte,
	now time.Time,
	cfg SizingConfig,
) ([]byte, error) {
	maxWire := cfg.maxWire()
	wireLen := cfg.OuterOverhead + baseAEADWireOverhead + len(ctrlFrame)
	if cfg.Window.Contains(wireLen) && cfg.Policy != PolicySplit && cfg.Window.Hi+1 <= maxWire {
		padLen := (cfg.Window.Hi + 1) - wireLen
		padded := make([]byte, len(ctrlFrame)+padLen)
		copy(padded, ctrlFrame)
		_, _ = rand.Read(padded[len(ctrlFrame):])
		return c.encodeRawPlaintext(nil, dir, sessionID, padded, now)
	}
	return c.encodeRawPlaintext(nil, dir, sessionID, ctrlFrame, now)
}

var globalFragCounter atomic.Uint32

func (c *Codec) nextFragID() uint32 {
	return globalFragCounter.Add(1)
}

// EncodeFrame encrypts an arbitrary Wire v3 inner frame body (e.g. FrameFECData,
// FrameFECRepair, FrameHARQNack, FrameLossReport) inside the AEAD envelope.
func (c *Codec) EncodeFrame(dir Direction, sessionID uint64, innerBody []byte, now time.Time) ([]byte, error) {
	return c.encodeRawPlaintext(nil, dir, sessionID, innerBody, now)
}

// encodeRawPlaintext encrypts an arbitrary inner body (v2 or v3 frame) inside
// the standard plainudp AEAD envelope.
func (c *Codec) encodeRawPlaintext(dst []byte, dir Direction, sessionID uint64, innerBody []byte, now time.Time) ([]byte, error) {
	bufPtr := packetPool.Get().(*[]byte)
	defer packetPool.Put(bufPtr)

	seq := c.sequence.Add(1)
	ts := uint64(now.Unix())

	plaintext := (*bufPtr)[:0]
	var hdrBuf [24]byte
	binary.BigEndian.PutUint64(hdrBuf[0:8], ts)
	binary.BigEndian.PutUint64(hdrBuf[8:16], seq)
	binary.BigEndian.PutUint64(hdrBuf[16:24], sessionID)
	plaintext = append(plaintext, hdrBuf[:]...)
	plaintext = append(plaintext, innerBody...)

	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("plainudp: random nonce failed: %w", err)
	}
	ad := [1]byte{byte(dir)}
	aead, err := c.aeadFor(dir)
	if err != nil {
		return nil, err
	}
	if dst == nil {
		dst = make([]byte, 0, HeaderSize+len(plaintext)+aead.Overhead())
	}
	dst = append(dst, nonce[:]...)
	dst = aead.Seal(dst, c.sealNonce(&nonce), plaintext, ad[:])
	return dst, nil
}

// DecodedFrame represents any authenticated Wire v2 or Wire v3 inner frame.
type DecodedFrame struct {
	SessionID uint64
	Timestamp uint64
	Seq       uint64
	FrameType byte // 0 for Wire v2 data; FramePaddedData / FrameFrag / FrameCalibProbe / ... for v3
	Body      []byte
}

// DecodeRawFrame authenticates a packet and returns its inner frame without
// assuming whether it is Wire v2 or Wire v3.
func (c *Codec) DecodeRawFrame(packet []byte, expectedDir Direction, now time.Time) (DecodedFrame, error) {
	if len(packet) < HeaderSize+24+1+16 {
		return DecodedFrame{}, ErrPacketTooShort
	}
	aead, err := c.aeadFor(expectedDir)
	if err != nil {
		return DecodedFrame{}, err
	}
	ad := [1]byte{byte(expectedDir)}
	bufPtr := packetPool.Get().(*[]byte)
	defer packetPool.Put(bufPtr)

	plaintext, err := aead.Open((*bufPtr)[:0], c.openNonce(packet), packet[HeaderSize:], ad[:])
	if err != nil {
		return DecodedFrame{}, ErrDecryptionFailed
	}
	if len(plaintext) < 25 {
		return DecodedFrame{}, ErrPacketTooShort
	}
	ts := binary.BigEndian.Uint64(plaintext[0:8])
	diff := int64(uint64(now.Unix())) - int64(ts)
	if diff < -int64(MaxTimestampSkew/time.Second) || diff > int64(MaxTimestampSkew/time.Second) {
		return DecodedFrame{}, ErrTimestampExpired
	}
	seq := binary.BigEndian.Uint64(plaintext[8:16])
	sid := binary.BigEndian.Uint64(plaintext[16:24])
	inner := plaintext[24:]
	bodyCopy := make([]byte, len(inner))
	copy(bodyCopy, inner)

	ftype := byte(0)
	if bodyCopy[0]&0x80 != 0 {
		ftype = bodyCopy[0]
	}
	return DecodedFrame{
		SessionID: sid,
		Timestamp: ts,
		Seq:       seq,
		FrameType: ftype,
		Body:      bodyCopy,
	}, nil
}

func (c *Codec) aeadFor(dir Direction) (aead interface {
	Overhead() int
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}, err error) {
	switch dir {
	case DirClientToServer:
		return c.c2sAEAD, nil
	case DirServerToClient:
		return c.s2cAEAD, nil
	default:
		return nil, ErrInvalidDirection
	}
}

// DecodeInnerBody extracts targetAddr + payload from a Wire v2 inner body or a
// Wire v3 FramePaddedData body.
func DecodeInnerBody(body []byte) (targetAddr string, payload []byte, err error) {
	if len(body) == 0 {
		return "", nil, ErrPacketTooShort
	}
	if body[0] == FramePaddedData {
		if len(body) < paddedFrameOverhead {
			return "", nil, ErrPacketTooShort
		}
		realLen := int(binary.BigEndian.Uint16(body[1:3]))
		if paddedFrameOverhead+realLen > len(body) {
			return "", nil, ErrPacketTooShort
		}
		body = body[paddedFrameOverhead : paddedFrameOverhead+realLen]
	}
	addr, raw, err := decodeTargetAddress(body)
	if err != nil {
		return "", nil, err
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	return addr, out, nil
}

// FragReassembler reassembles FrameFrag datagrams with bounded memory & TTL.
type FragReassembler struct {
	mu      sync.Mutex
	entries map[uint64]*fragEntry
	ttl     time.Duration
	maxHeld int
}

type fragEntry struct {
	total    int
	received int
	chunks   [][]byte
	created  time.Time
}

// NewFragReassembler creates a bounded reassembler (default 2s TTL, 512 entries).
func NewFragReassembler(ttl time.Duration, maxHeld int) *FragReassembler {
	if ttl <= 0 {
		ttl = 2 * time.Second
	}
	if maxHeld <= 0 {
		maxHeld = 512
	}
	return &FragReassembler{
		entries: make(map[uint64]*fragEntry),
		ttl:     ttl,
		maxHeld: maxHeld,
	}
}

// ErrIncompleteFragment indicates a valid fragment was stored awaiting siblings.
var ErrIncompleteFragment = errors.New("plainudp: awaiting remaining fragments")

// Push ingests a FrameFrag body and returns the reassembled inner body once
// all fragments have arrived.
func (r *FragReassembler) Push(sessionID uint64, frameBody []byte, now time.Time) (assembled []byte, complete bool, err error) {
	if len(frameBody) < fragFrameOverhead || frameBody[0] != FrameFrag {
		return nil, false, ErrPacketTooShort
	}
	fragID := binary.BigEndian.Uint32(frameBody[1:5])
	idx := int(frameBody[5])
	total := int(frameBody[6])
	chunkLen := int(binary.BigEndian.Uint16(frameBody[7:9]))
	if total == 0 || idx >= total || fragFrameOverhead+chunkLen > len(frameBody) {
		return nil, false, ErrPacketTooShort
	}
	chunk := make([]byte, chunkLen)
	copy(chunk, frameBody[fragFrameOverhead:fragFrameOverhead+chunkLen])

	key := (sessionID << 32) ^ uint64(fragID)

	r.mu.Lock()
	defer r.mu.Unlock()

	// Evict stale entries opportunistically.
	if len(r.entries) >= r.maxHeld {
		for k, e := range r.entries {
			if now.Sub(e.created) > r.ttl {
				delete(r.entries, k)
			}
		}
		if len(r.entries) >= r.maxHeld {
			// Evict one oldest entry.
			var oldestKey uint64
			var oldestTime time.Time
			for k, e := range r.entries {
				if oldestTime.IsZero() || e.created.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.created
				}
			}
			delete(r.entries, oldestKey)
		}
	}

	e, exists := r.entries[key]
	if !exists || e.total != total || now.Sub(e.created) > r.ttl {
		e = &fragEntry{
			total:   total,
			chunks:  make([][]byte, total),
			created: now,
		}
		r.entries[key] = e
	}
	if e.chunks[idx] == nil {
		e.chunks[idx] = chunk
		e.received++
	}
	if e.received < e.total {
		return nil, false, nil
	}
	delete(r.entries, key)
	totalLen := 0
	for _, c := range e.chunks {
		totalLen += len(c)
	}
	out := make([]byte, 0, totalLen)
	for _, c := range e.chunks {
		out = append(out, c...)
	}
	return out, true, nil
}
