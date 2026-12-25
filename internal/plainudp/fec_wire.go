package plainudp

import (
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"
)

// FrameLossReport carries receiver-observed sequence-gap telemetry back to the
// sender so AutoFECController closes the loop on live links.
// Wire format: [0x8A][4B observed][4B lost][1B maxBurst] (10 bytes).
const FrameLossReport byte = 0x8A

// FrameSessionSync announces Wire v3 session capabilities along with
// client-calibrated downlink PMTU, DropWindow, and measured RTT.
// Wire format: [0x8B][2B maxWire][2B winLo][2B winHi][2B rttMs][1B flags][1B reserved][optional pad]
const FrameSessionSync byte = 0x8B

const (
	SessionSyncFlagFEC         uint8 = 1 << 0
	SessionSyncFlagHARQ        uint8 = 1 << 1
	SessionSyncFlagPolicySplit uint8 = 1 << 2
)

const (
	fecDataHdrLen         = 9  // [0x85][4B genID][1B symIdx][1B genK][2B bodyLen]
	fecRepairHdrLen       = 9  // [0x86][4B genID][1B repairIdx][1B genK][2B bodyLen]
	harqNackHdrLen        = 6  // [0x87][4B genID][1B missingCount]
	lossReportLen         = 10 // [0x8A][4B observed][4B lost][1B maxBurst]
	sessionSyncLen        = 11 // [0x8B][2B maxWire][2B winLo][2B winHi][2B rttMs][1B flags][1B reserved]
	defaultGenTTL         = 400 * time.Millisecond
	minGenTTL             = 250 * time.Millisecond
	maxGenTTL             = 1500 * time.Millisecond
	defaultMaxGens        = 256
	maxSenderGensCap      = 512
	defaultMaxDecGen      = 256
	maxRecvGensCap        = 512
	defaultMaxSenderBytes = 4 << 20 // 4 MiB per-session sender HARQ retention cap
	defaultMaxRecvBytes   = 4 << 20 // 4 MiB per-session receiver FEC state cap
	defaultMaxHARQ        = 4       // max extra repair symbols sent per HARQ NACK round
	defaultMaxRounds      = 2       // max HARQ NACK rounds per generation
	defaultHARQWait       = 18 * time.Millisecond
	defaultNackRetry      = 35 * time.Millisecond
	fecSymbolMetaOverhead = 64
)

// EncodeInnerBody encodes [ATYP+addr][payload] using the exact Wire v2 inner format.
func EncodeInnerBody(targetAddr string, payload []byte) ([]byte, error) {
	inner, err := appendTargetAddress(make([]byte, 0, len(targetAddr)+8+len(payload)), targetAddr)
	if err != nil {
		return nil, err
	}
	return append(inner, payload...), nil
}

// ---- Frame encoders / parsers ----

func EncodeFECDataFrame(genID uint32, symIdx, genK uint8, innerBody []byte) []byte {
	out := make([]byte, fecDataHdrLen+len(innerBody))
	out[0] = FrameFECData
	binary.BigEndian.PutUint32(out[1:5], genID)
	out[5] = symIdx
	out[6] = genK
	binary.BigEndian.PutUint16(out[7:9], uint16(len(innerBody)))
	copy(out[9:], innerBody)
	return out
}

func EncodeFECRepairFrame(sym FECSymbol) []byte {
	out := make([]byte, fecRepairHdrLen+len(sym.Data))
	out[0] = FrameFECRepair
	binary.BigEndian.PutUint32(out[1:5], sym.GenID)
	out[5] = sym.Index
	out[6] = sym.K
	binary.BigEndian.PutUint16(out[7:9], uint16(len(sym.Data)))
	copy(out[9:], sym.Data)
	return out
}

func ParseFECFrame(body []byte) (FECSymbol, error) {
	if len(body) < fecDataHdrLen {
		return FECSymbol{}, ErrPacketTooShort
	}
	if body[0] != FrameFECData && body[0] != FrameFECRepair {
		return FECSymbol{}, errors.New("plainudp/fec: not an FEC frame")
	}
	genID := binary.BigEndian.Uint32(body[1:5])
	symIdx := body[5]
	genK := body[6]
	dataLen := int(binary.BigEndian.Uint16(body[7:9]))
	if genK == 0 || int(genK) > MaxFECGenK || fecDataHdrLen+dataLen > len(body) {
		return FECSymbol{}, ErrPacketTooShort
	}
	cp := make([]byte, dataLen)
	copy(cp, body[9:9+dataLen])
	return FECSymbol{
		GenID: genID,
		Index: symIdx,
		K:     genK,
		Data:  cp,
	}, nil
}

func EncodeHARQNackFrame(genID uint32, missingCount uint8, missingIdxs []uint8) []byte {
	if len(missingIdxs) > MaxFECRepair {
		missingIdxs = missingIdxs[:MaxFECRepair]
	}
	out := make([]byte, harqNackHdrLen+len(missingIdxs))
	out[0] = FrameHARQNack
	binary.BigEndian.PutUint32(out[1:5], genID)
	out[5] = missingCount
	copy(out[6:], missingIdxs)
	return out
}

func ParseHARQNackFrame(body []byte) (genID uint32, missingCount int, ok bool) {
	if len(body) < harqNackHdrLen || body[0] != FrameHARQNack {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(body[1:5]), int(body[5]), true
}

func EncodeLossReportFrame(observed, lost uint32, maxBurst uint8) []byte {
	out := make([]byte, lossReportLen)
	out[0] = FrameLossReport
	binary.BigEndian.PutUint32(out[1:5], observed)
	binary.BigEndian.PutUint32(out[5:9], lost)
	out[9] = maxBurst
	return out
}

func ParseLossReportFrame(body []byte) (observed, lost int, maxBurst int, ok bool) {
	if len(body) < lossReportLen || body[0] != FrameLossReport {
		return 0, 0, 0, false
	}
	obs := int(binary.BigEndian.Uint32(body[1:5]))
	l := int(binary.BigEndian.Uint32(body[5:9]))
	mb := int(body[9])
	return obs, l, mb, true
}

// SessionSyncInfo carries Wire v3 capability, calibrated downlink sizing, and
// measured RTT from client to server.
type SessionSyncInfo struct {
	MaxWire int
	Window  DropWindow
	RTT     time.Duration
	Flags   uint8
}

func EncodeSessionSyncFrame(info SessionSyncInfo) []byte {
	out := make([]byte, sessionSyncLen)
	out[0] = FrameSessionSync
	maxWire := info.MaxWire
	if maxWire < 0 {
		maxWire = 0
	} else if maxWire > 65535 {
		maxWire = 65535
	}
	winLo, winHi := 0, 0
	if info.Window.Active() {
		winLo = min(max(info.Window.Lo, 0), 65535)
		winHi = min(max(info.Window.Hi, 0), 65535)
	}
	rttMs := 0
	if info.RTT > 0 {
		ms := int((info.RTT + time.Millisecond/2) / time.Millisecond)
		if ms < 1 {
			ms = 1
		}
		if ms > 65535 {
			ms = 65535
		}
		rttMs = ms
	}
	binary.BigEndian.PutUint16(out[1:3], uint16(maxWire))
	binary.BigEndian.PutUint16(out[3:5], uint16(winLo))
	binary.BigEndian.PutUint16(out[5:7], uint16(winHi))
	binary.BigEndian.PutUint16(out[7:9], uint16(rttMs))
	out[9] = info.Flags
	out[10] = 0
	return out
}

func ParseSessionSyncFrame(body []byte) (SessionSyncInfo, bool) {
	if len(body) < sessionSyncLen || body[0] != FrameSessionSync {
		return SessionSyncInfo{}, false
	}
	maxWire := int(binary.BigEndian.Uint16(body[1:3]))
	winLo := int(binary.BigEndian.Uint16(body[3:5]))
	winHi := int(binary.BigEndian.Uint16(body[5:7]))
	rttMs := int(binary.BigEndian.Uint16(body[7:9]))
	flags := body[9]
	var win DropWindow
	if winHi >= winLo && winHi > 0 {
		win = DropWindow{Lo: winLo, Hi: winHi}
	}
	return SessionSyncInfo{
		MaxWire: maxWire,
		Window:  win,
		RTT:     time.Duration(rttMs) * time.Millisecond,
		Flags:   flags,
	}, true
}

// ---- Sender-side generation tracker (emits FEC + serves bounded HARQ) ----

type sentFECGen struct {
	genID       uint32
	sources     [][]byte
	sentRepairs int
	harqSent    int
	sealedAt    time.Time
	byteSize    int
}

func sentGenByteSize(sources [][]byte) int {
	n := 0
	for _, s := range sources {
		n += len(s) + fecSymbolMetaOverhead
	}
	return n
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

// FECSender tracks active FEC generations, generates systematic GF(256) repair
// symbols when AutoFECController is ACTIVE, and answers bounded HARQ NACKs.
type FECSender struct {
	mu              sync.Mutex
	ctrl            *AutoFECController
	genK            int
	nextGen         uint32
	curSrc          [][]byte
	curGen          uint32
	curAt           time.Time
	repairs         int
	harqOn          bool
	ring            map[uint32]*sentFECGen
	order           []uint32
	ringBytes       int
	maxBytes        int
	ttl             time.Duration
	maxGens         int
	rtt             time.Duration
	rateWindowStart time.Time
	rateWindowGens  int
	genRatePerSec   float64
}

// NewFECSender builds a sender bound to ctrl (may be nil to disable FEC).
func NewFECSender(ctrl *AutoFECController) *FECSender {
	genK := 12
	if ctrl != nil {
		genK = ctrl.cfg.GenK
	}
	return &FECSender{
		ctrl:     ctrl,
		genK:     genK,
		nextGen:  1,
		ring:     make(map[uint32]*sentFECGen, 16),
		ttl:      defaultGenTTL,
		maxGens:  defaultMaxGens,
		maxBytes: defaultMaxSenderBytes,
	}
}

// SetRTT feeds a live round-trip time sample so the HARQ retention TTL and
// generation capacity scale to cover multiple HARQ rounds within the byte cap.
func (s *FECSender) SetRTT(rtt time.Duration) {
	if s == nil || rtt <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rtt == 0 {
		s.rtt = rtt
	} else {
		s.rtt = (3*s.rtt + rtt) / 4
	}
	s.ttl = clampDuration(3*s.rtt+100*time.Millisecond, minGenTTL, maxGenTTL)
	s.recomputeCapacityLocked()
}

func (s *FECSender) recomputeCapacityLocked() {
	desired := defaultMaxGens
	if s.genRatePerSec > 0 {
		needed := int(math.Ceil(s.genRatePerSec * s.ttl.Seconds() * 1.25))
		if needed > desired {
			desired = needed
		}
	}
	if desired > maxSenderGensCap {
		desired = maxSenderGensCap
	}
	s.maxGens = desired
}

func (s *FECSender) recordSealedGenLocked(now time.Time) {
	if s.rateWindowStart.IsZero() {
		s.rateWindowStart = now
		s.rateWindowGens = 1
		return
	}
	s.rateWindowGens++
	elapsed := now.Sub(s.rateWindowStart)
	if elapsed >= 100*time.Millisecond {
		inst := float64(s.rateWindowGens) / elapsed.Seconds()
		if s.genRatePerSec == 0 {
			s.genRatePerSec = inst
		} else {
			s.genRatePerSec = 0.35*inst + 0.65*s.genRatePerSec
		}
		s.rateWindowStart = now
		s.rateWindowGens = 0
		s.recomputeCapacityLocked()
	}
}

// Active reports whether the sender is currently emitting FEC frames.
func (s *FECSender) Active() bool {
	if s == nil || s.ctrl == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctrl.cfg.Mode == FECModeOff {
		return false
	}
	return s.repairs > 0 || s.ctrl.cfg.Mode == FECModeOn
}

// OnLossReport feeds receiver loss telemetry into AutoFECController.
func (s *FECSender) OnLossReport(observed, lost, maxBurst int, now time.Time) FECDecision {
	if s == nil || s.ctrl == nil {
		return FECDecision{}
	}
	dec := s.ctrl.Update(LinkTelemetry{
		ObservedPackets: observed,
		LostPackets:     lost,
		MaxBurstLoss:    maxBurst,
		Now:             now,
	})
	s.mu.Lock()
	s.repairs = dec.Repairs
	s.harqOn = dec.HARQEnabled
	s.mu.Unlock()
	return dec
}

// CurrentRepairs returns the active repair count (0 when CALM).
func (s *FECSender) CurrentRepairs() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.repairs
}

// WrapData wraps an innerBody into a FrameFECData packet (zero wait) and, when
// the generation fills to genK, returns the GF(256) repair frame bodies to send.
// If FEC is CALM (repairs == 0) and no partial generation is open, it returns
// (nil, nil, false) so the caller emits a plain zero-overhead Wire v2/v3 packet.
func (s *FECSender) WrapData(innerBody []byte, now time.Time) (dataFrame []byte, repairFrames [][]byte, usedFEC bool) {
	if s == nil || s.ctrl == nil {
		return nil, nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(now)

	active := s.repairs > 0 || s.ctrl.cfg.Mode == FECModeOn
	if !active && len(s.curSrc) == 0 {
		return nil, nil, false
	}

	if len(s.curSrc) == 0 {
		s.curGen = s.nextGen
		s.nextGen++
		if s.nextGen == 0 {
			s.nextGen = 1
		}
		s.curAt = now
	}
	symIdx := uint8(len(s.curSrc))
	cp := make([]byte, len(innerBody))
	copy(cp, innerBody)
	s.curSrc = append(s.curSrc, cp)

	dataFrame = EncodeFECDataFrame(s.curGen, symIdx, uint8(s.genK), cp)

	if len(s.curSrc) >= s.genK {
		repairFrames = s.sealCurrentLocked(now)
	}
	return dataFrame, repairFrames, true
}

// FlushIdle seals a partially filled generation if it has waited >= maxWait
// so interactive/sparse UDP traffic still receives FEC protection promptly.
func (s *FECSender) FlushIdle(now time.Time, maxWait time.Duration) (tailFrames [][]byte) {
	if s == nil || s.ctrl == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if len(s.curSrc) == 0 || now.Sub(s.curAt) < maxWait {
		return nil
	}
	// Pad note: receivers learn exact K from each symbol; emit repairs for len(curSrc).
	k := len(s.curSrc)
	genID := s.curGen
	sources := s.curSrc
	s.curSrc = nil
	s.curAt = time.Time{}
	repairs := s.repairs
	if repairs <= 0 && s.ctrl.cfg.Mode == FECModeOn {
		repairs = 1
	}
	if repairs > k {
		repairs = k
	}
	if repairs <= 0 {
		return nil
	}
	syms, err := EncodeFECBlock(genID, sources, 0, repairs)
	if err != nil {
		return nil
	}
	s.storeGenLocked(&sentFECGen{
		genID:       genID,
		sources:     sources,
		sentRepairs: len(syms),
		sealedAt:    now,
	})
	out := make([][]byte, 0, len(syms))
	for _, sym := range syms {
		out = append(out, EncodeFECRepairFrame(sym))
	}
	return out
}

func (s *FECSender) sealCurrentLocked(now time.Time) [][]byte {
	k := len(s.curSrc)
	genID := s.curGen
	sources := s.curSrc
	s.curSrc = nil
	s.curAt = time.Time{}

	repairs := s.repairs
	if repairs <= 0 && s.ctrl.cfg.Mode == FECModeOn {
		repairs = 1
	}
	if repairs > k {
		repairs = k
	}
	if repairs <= 0 {
		return nil
	}
	syms, err := EncodeFECBlock(genID, sources, 0, repairs)
	if err != nil {
		return nil
	}
	s.storeGenLocked(&sentFECGen{
		genID:       genID,
		sources:     sources,
		sentRepairs: len(syms),
		sealedAt:    now,
	})
	out := make([][]byte, 0, len(syms))
	for _, sym := range syms {
		out = append(out, EncodeFECRepairFrame(sym))
	}
	return out
}

func (s *FECSender) storeGenLocked(g *sentFECGen) {
	s.recordSealedGenLocked(g.sealedAt)
	if g.byteSize == 0 {
		g.byteSize = sentGenByteSize(g.sources)
	}
	if old, exists := s.ring[g.genID]; exists {
		s.ringBytes -= old.byteSize
	} else {
		s.order = append(s.order, g.genID)
	}
	s.ring[g.genID] = g
	s.ringBytes += g.byteSize
	for len(s.order) > s.maxGens || (s.maxBytes > 0 && s.ringBytes > s.maxBytes && len(s.order) > 1) {
		oldest := s.order[0]
		s.order = s.order[1:]
		if old := s.ring[oldest]; old != nil {
			s.ringBytes -= old.byteSize
		}
		delete(s.ring, oldest)
	}
	if s.ringBytes < 0 {
		s.ringBytes = 0
	}
}

func (s *FECSender) pruneLocked(now time.Time) {
	keep := s.order[:0]
	for _, gid := range s.order {
		g := s.ring[gid]
		if g == nil || now.Sub(g.sealedAt) > s.ttl {
			if g != nil {
				s.ringBytes -= g.byteSize
			}
			delete(s.ring, gid)
			continue
		}
		keep = append(keep, gid)
	}
	s.order = keep
	if s.ringBytes < 0 {
		s.ringBytes = 0
	}
}

// HandleHARQNack generates up to defaultMaxHARQ bounded extra repair frames for
// a retained generation. Returns nil if HARQ is disabled, generation expired, or
// the extra-bandwidth budget for this generation is exhausted.
func (s *FECSender) HandleHARQNack(genID uint32, missingCount int, now time.Time) [][]byte {
	if s == nil || s.ctrl == nil || missingCount <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if !s.harqOn && !s.ctrl.cfg.EnableHARQ {
		return nil
	}
	g := s.ring[genID]
	if g == nil || now.Sub(g.sealedAt) > s.ttl {
		return nil
	}
	budget := min(missingCount, defaultMaxHARQ)
	if g.harqSent+budget > defaultMaxHARQ*defaultMaxRounds {
		budget = defaultMaxHARQ*defaultMaxRounds - g.harqSent
	}
	if g.sentRepairs+budget > MaxFECRepair {
		budget = MaxFECRepair - g.sentRepairs
	}
	if budget <= 0 {
		return nil
	}
	syms, err := EncodeFECBlock(genID, g.sources, g.sentRepairs, budget)
	if err != nil || len(syms) == 0 {
		return nil
	}
	g.sentRepairs += len(syms)
	g.harqSent += len(syms)
	out := make([][]byte, 0, len(syms))
	for _, sym := range syms {
		out = append(out, EncodeFECRepairFrame(sym))
	}
	return out
}

// ---- Receiver-side FEC decoder, bounded HARQ requester & loss reporter ----

type recvFECEntry struct {
	dec        *FECGenerationDecoder
	delivered  []bool
	kFinalized bool // true once a repair symbol has established the authoritative sealed K
	byteSize   int
	lastAt     time.Time
	nackSentAt time.Time
	nackRounds int
}

// FECReceiver reassembles incoming FEC generations, delivers original and
// recovered payloads with zero duplicates, emits bounded HARQ NACKs when a
// generation stalls short of K, and tracks sequence-gap loss reports.
type FECReceiver struct {
	mu          sync.Mutex
	gens        map[uint32]*recvFECEntry
	order       []uint32
	heldBytes   int
	maxBytes    int
	ttl         time.Duration
	maxHeld     int
	rtt         time.Duration
	harqEnabled bool
	harqWait    time.Duration
	nackRetry   time.Duration
	// Sequence-gap telemetry
	seqInit      bool
	maxSeq       uint64
	obsCount     int
	lostCount    int
	gaps         []seqGap
	frozenBurst  int
	lastReportAt time.Time
}

// A gap is a half-open range of missing wire sequence numbers. Keep only
// the most recent ranges repairable by late arrivals, even on a busy link.
type seqGap struct{ start, end uint64 }

const maxOpenGaps = 64

func (r *FECReceiver) rememberGap(g seqGap) {
	if g.start >= g.end {
		return
	}
	if len(r.gaps) == maxOpenGaps {
		first := r.gaps[0]
		r.frozenBurst = max(r.frozenBurst, int(first.end-first.start))
		r.gaps = append(r.gaps[:0], r.gaps[1:]...)
	}
	r.gaps = append(r.gaps, g)
}

// Late packets can only close their own hole in the current report.
// Their slot was already included in obsCount when the gap was opened.
func (r *FECReceiver) fillGap(seq uint64) {
	for i, g := range r.gaps {
		if seq < g.start || seq >= g.end {
			continue
		}
		r.lostCount--
		r.gaps = append(r.gaps[:i], r.gaps[i+1:]...)
		r.rememberGap(seqGap{g.start, seq})
		r.rememberGap(seqGap{seq + 1, g.end})
		return
	}
}

// NewFECReceiver builds a bounded receiver.
func NewFECReceiver(enableHARQ bool) *FECReceiver {
	return &FECReceiver{
		gens:        make(map[uint32]*recvFECEntry, 16),
		ttl:         defaultGenTTL,
		maxHeld:     defaultMaxDecGen,
		maxBytes:    defaultMaxRecvBytes,
		harqEnabled: enableHARQ,
		harqWait:    defaultHARQWait,
		nackRetry:   defaultNackRetry,
	}
}

// SetRTT feeds a live round-trip time sample so receiver retention, HARQ wait,
// and NACK retry spacing adapt cleanly to the link's RTT.
func (r *FECReceiver) SetRTT(rtt time.Duration) {
	if r == nil || rtt <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rtt == 0 {
		r.rtt = rtt
	} else {
		r.rtt = (3*r.rtt + rtt) / 4
	}
	r.ttl = clampDuration(3*r.rtt+100*time.Millisecond, minGenTTL, maxGenTTL)
	r.harqWait = clampDuration(r.rtt/4, defaultHARQWait, 60*time.Millisecond)
	r.nackRetry = clampDuration(r.rtt+15*time.Millisecond, defaultNackRetry, 500*time.Millisecond)
	if r.ttl > defaultGenTTL {
		scaled := int(float64(defaultMaxDecGen) * (r.ttl.Seconds() / defaultGenTTL.Seconds()))
		if scaled > maxRecvGensCap {
			scaled = maxRecvGensCap
		}
		if scaled > r.maxHeld {
			r.maxHeld = scaled
		}
	}
}

// ObserveSeq records a regular data packet.
func (r *FECReceiver) ObserveSeq(seq uint64, now time.Time) (reportFrame []byte) {
	return r.ObserveFrame(seq, 0, now)
}

// ObserveFrame accounts for every authenticated wire sequence, including
// feedback. Feedback must never elicit another loss report: leave a due
// report pending until the next non-feedback frame.
func (r *FECReceiver) ObserveFrame(seq uint64, frameType byte, now time.Time) []byte {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.seqInit {
		r.seqInit = true
		r.maxSeq = seq
		r.obsCount = 1
		r.lastReportAt = now
		return nil
	}
	if seq <= r.maxSeq {
		r.fillGap(seq)
		return nil
	}
	if gap := seq - r.maxSeq - 1; gap > 0 && gap < 512 {
		r.rememberGap(seqGap{r.maxSeq + 1, seq})
		r.lostCount += int(gap)
		r.obsCount += int(gap)
	}
	r.obsCount++
	r.maxSeq = seq
	if frameType == FrameLossReport || frameType == FrameHARQNack {
		return nil
	}

	elapsed := now.Sub(r.lastReportAt)
	periodic := r.obsCount >= 16 && elapsed >= 200*time.Millisecond
	if !periodic && (elapsed < 80*time.Millisecond || r.lostCount < 2) {
		return nil
	}
	mb := r.frozenBurst
	for _, g := range r.gaps {
		mb = max(mb, int(g.end-g.start))
	}
	if !periodic && mb < 2 {
		return nil
	}
	obs := r.obsCount
	lost := r.lostCount
	r.obsCount = 0
	r.lostCount = 0
	r.gaps = r.gaps[:0]
	r.frozenBurst = 0
	r.lastReportAt = now
	if obs <= 0 {
		return nil
	}
	if mb > 255 {
		mb = 255
	}
	return EncodeLossReportFrame(uint32(obs), uint32(lost), uint8(mb))
}

// PushSymbol ingests a FrameFECData or FrameFECRepair symbol and returns all
// newly available source innerBodies (original immediately + any GF(256)-recovered
// missing bodies once the generation reaches K symbols).
func (r *FECReceiver) PushSymbol(sym FECSymbol, isRepair bool, now time.Time) (deliveries [][]byte, err error) {
	if r == nil {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.pruneLocked(now)

	k := int(sym.K)
	if k <= 0 || k > MaxFECGenK {
		return nil, errors.New("plainudp/fec: invalid K")
	}
	if !isRepair && int(sym.Index) >= k {
		return nil, errors.New("plainudp/fec: invalid source index")
	}
	if isRepair && int(sym.Index) < k {
		return nil, errors.New("plainudp/fec: invalid repair index")
	}

	e, exists := r.gens[sym.GenID]
	if !exists {
		for len(r.order) >= r.maxHeld || (r.maxBytes > 0 && r.heldBytes >= r.maxBytes && len(r.order) > 0) {
			r.evictOldestLocked()
		}
		e = &recvFECEntry{
			dec:        NewFECGenerationDecoder(sym.GenID, k, now),
			delivered:  make([]bool, k),
			kFinalized: isRepair,
			lastAt:     now,
		}
		r.gens[sym.GenID] = e
		r.order = append(r.order, sym.GenID)
	} else if e.dec.K != k {
		// Handle tail-flushed short generations where data frames carry nominal GenK
		// while repair frames carry the authoritative sealed actualK (<= GenK):
		//   1. Repair arrives after data frames: shrink decoder from GenK -> actualK,
		//      preserving all received sources and marking kFinalized=true.
		//   2. Data arrives after a repair already finalized actualK: accept any source
		//      with index < actualK and nominal K >= actualK by normalizing sym.K to actualK,
		//      without discarding previously buffered repair symbols.
		if isRepair {
			if e.kFinalized || k > e.dec.K {
				return nil, errors.New("plainudp/fec: mismatched K")
			}
			for i := k; i < e.dec.K; i++ {
				if e.dec.sources[i] != nil {
					return nil, errors.New("plainudp/fec: mismatched K")
				}
			}
			nd := NewFECGenerationDecoder(sym.GenID, k, e.dec.CreatedAt)
			for i := 0; i < k; i++ {
				if e.dec.sources[i] != nil && len(e.dec.sources[i]) >= 2 {
					origLen := int(binary.BigEndian.Uint16(e.dec.sources[i][0:2]))
					if 2+origLen <= len(e.dec.sources[i]) {
						_, _, _ = nd.AddSymbol(FECSymbol{
							GenID: sym.GenID,
							Index: uint8(i),
							K:     uint8(k),
							Data:  e.dec.sources[i][2 : 2+origLen],
						})
					}
				}
			}
			e.dec = nd
			e.kFinalized = true
			if len(e.delivered) > k {
				e.delivered = e.delivered[:k]
			}
		} else if e.kFinalized && k >= e.dec.K && int(sym.Index) < e.dec.K {
			sym.K = uint8(e.dec.K)
			k = e.dec.K
		} else {
			return nil, errors.New("plainudp/fec: mismatched K")
		}
	} else if isRepair {
		e.kFinalized = true
	}
	k = e.dec.K
	e.lastAt = now

	// Deliver source symbol immediately (zero-latency fast path).
	if !isRepair && int(sym.Index) < k && !e.delivered[sym.Index] {
		e.delivered[sym.Index] = true
		cp := make([]byte, len(sym.Data))
		copy(cp, sym.Data)
		deliveries = append(deliveries, cp)
	}

	beforeBytes := e.byteSize
	recovered, complete, err := e.dec.AddSymbol(sym)
	afterBytes := recvEntryByteSize(e.dec)
	e.byteSize = afterBytes
	r.heldBytes += afterBytes - beforeBytes
	if r.heldBytes < 0 {
		r.heldBytes = 0
	}
	for r.maxBytes > 0 && r.heldBytes > r.maxBytes && len(r.order) > 1 {
		if r.order[0] == sym.GenID {
			// Preserve the active generation; evict the next oldest instead.
			victim := r.order[1]
			r.order = append(r.order[:1], r.order[2:]...)
			if ve := r.gens[victim]; ve != nil {
				r.heldBytes -= ve.byteSize
			}
			delete(r.gens, victim)
			continue
		}
		r.evictOldestLocked()
	}
	if err != nil {
		return deliveries, err
	}
	if len(recovered) > 0 {
		for idx := 0; idx < k; idx++ {
			if body, ok := recovered[idx]; ok && !e.delivered[idx] {
				e.delivered[idx] = true
				deliveries = append(deliveries, body)
			}
		}
	}
	if complete {
		// Keep entry briefly so late duplicates aren't re-delivered; pruneLocked cleans it after TTL.
		e.nackRounds = defaultMaxRounds
	}
	return deliveries, nil
}

func recvEntryByteSize(dec *FECGenerationDecoder) int {
	if dec == nil {
		return 0
	}
	n := 0
	for _, s := range dec.sources {
		if s != nil {
			n += len(s) + fecSymbolMetaOverhead
		}
	}
	for _, rp := range dec.repairs {
		n += len(rp) + fecSymbolMetaOverhead
	}
	return n
}

func (r *FECReceiver) evictOldestLocked() {
	if len(r.order) == 0 {
		return
	}
	oldest := r.order[0]
	r.order = r.order[1:]
	if old := r.gens[oldest]; old != nil {
		r.heldBytes -= old.byteSize
	}
	delete(r.gens, oldest)
	if r.heldBytes < 0 {
		r.heldBytes = 0
	}
}

// PendingHARQNacks returns bounded FrameHARQNack frame bodies for incomplete
// generations that have stalled for >= harqWait without exceeding maxRounds.
func (r *FECReceiver) PendingHARQNacks(now time.Time) [][]byte {
	if r == nil || !r.harqEnabled {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)

	retryInterval := r.nackRetry
	if retryInterval <= 0 {
		retryInterval = defaultNackRetry
	}

	var out [][]byte
	for _, gid := range r.order {
		e := r.gens[gid]
		if e == nil || e.dec.decoded {
			continue
		}
		missing := e.dec.MissingCount()
		if missing <= 0 || e.nackRounds >= defaultMaxRounds {
			continue
		}
		if now.Sub(e.lastAt) < r.harqWait {
			continue
		}
		if !e.nackSentAt.IsZero() && now.Sub(e.nackSentAt) < retryInterval {
			continue
		}
		var idxs []uint8
		for i := 0; i < e.dec.K && i < len(e.dec.sources); i++ {
			if e.dec.sources[i] == nil {
				idxs = append(idxs, uint8(i))
			}
		}
		req := min(missing, defaultMaxHARQ)
		out = append(out, EncodeHARQNackFrame(gid, uint8(req), idxs))
		e.nackSentAt = now
		e.nackRounds++
	}
	return out
}

func (r *FECReceiver) pruneLocked(now time.Time) {
	keep := r.order[:0]
	for _, gid := range r.order {
		e := r.gens[gid]
		if e == nil || now.Sub(e.lastAt) > r.ttl {
			if e != nil {
				r.heldBytes -= e.byteSize
			}
			delete(r.gens, gid)
			continue
		}
		keep = append(keep, gid)
	}
	r.order = keep
	if r.heldBytes < 0 {
		r.heldBytes = 0
	}
}
