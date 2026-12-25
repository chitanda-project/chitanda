package plainudp

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// FrameLossReport carries receiver-observed sequence-gap telemetry back to the
// sender so AutoFECController closes the loop on live links.
// Wire format: [0x8A][4B observed][4B lost][1B maxBurst] (10 bytes).
const FrameLossReport byte = 0x8A

const (
	fecDataHdrLen    = 9  // [0x85][4B genID][1B symIdx][1B genK][2B bodyLen]
	fecRepairHdrLen  = 9  // [0x86][4B genID][1B repairIdx][1B genK][2B bodyLen]
	harqNackHdrLen   = 6  // [0x87][4B genID][1B missingCount]
	lossReportLen    = 10 // [0x8A][4B observed][4B lost][1B maxBurst]
	defaultGenTTL    = 250 * time.Millisecond
	defaultMaxGens   = 16
	defaultMaxDecGen = 64
	defaultMaxHARQ   = 4 // max extra repair symbols sent per HARQ NACK round
	defaultMaxRounds = 2 // max HARQ NACK rounds per generation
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

// ---- Sender-side generation tracker (emits FEC + serves bounded HARQ) ----

type sentFECGen struct {
	genID       uint32
	sources     [][]byte
	sentRepairs int
	harqSent    int
	sealedAt    time.Time
}

// FECSender tracks active FEC generations, generates systematic GF(256) repair
// symbols when AutoFECController is ACTIVE, and answers bounded HARQ NACKs.
type FECSender struct {
	mu      sync.Mutex
	ctrl    *AutoFECController
	genK    int
	nextGen uint32
	curSrc  [][]byte
	curGen  uint32
	curAt   time.Time
	repairs int
	harqOn  bool
	ring    map[uint32]*sentFECGen
	order   []uint32
	ttl     time.Duration
	maxGens int
}

// NewFECSender builds a sender bound to ctrl (may be nil to disable FEC).
func NewFECSender(ctrl *AutoFECController) *FECSender {
	genK := 12
	if ctrl != nil {
		genK = ctrl.cfg.GenK
	}
	return &FECSender{
		ctrl:    ctrl,
		genK:    genK,
		nextGen: 1,
		ring:    make(map[uint32]*sentFECGen, defaultMaxGens),
		ttl:     defaultGenTTL,
		maxGens: defaultMaxGens,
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
	if _, exists := s.ring[g.genID]; !exists {
		s.order = append(s.order, g.genID)
	}
	s.ring[g.genID] = g
	for len(s.order) > s.maxGens {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.ring, oldest)
	}
}

func (s *FECSender) pruneLocked(now time.Time) {
	keep := s.order[:0]
	for _, gid := range s.order {
		g := s.ring[gid]
		if g == nil || now.Sub(g.sealedAt) > s.ttl {
			delete(s.ring, gid)
			continue
		}
		keep = append(keep, gid)
	}
	s.order = keep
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
	ttl         time.Duration
	maxHeld     int
	harqEnabled bool
	harqWait    time.Duration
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
		gens:        make(map[uint32]*recvFECEntry, defaultMaxDecGen),
		ttl:         defaultGenTTL,
		maxHeld:     defaultMaxDecGen,
		harqEnabled: enableHARQ,
		harqWait:    18 * time.Millisecond,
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

	e, exists := r.gens[sym.GenID]
	if !exists {
		if len(r.order) >= r.maxHeld {
			oldest := r.order[0]
			r.order = r.order[1:]
			delete(r.gens, oldest)
		}
		e = &recvFECEntry{
			dec:       NewFECGenerationDecoder(sym.GenID, k, now),
			delivered: make([]bool, k),
			lastAt:    now,
		}
		r.gens[sym.GenID] = e
		r.order = append(r.order, sym.GenID)
	} else if e.dec.K != k {
		// Handle tail-flushed generation where actual K < nominal GenK: preserve already-received sources.
		if isRepair && k < e.dec.K {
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
			for rIdx, rData := range e.dec.repairs {
				nd.repairs[rIdx] = rData
			}
			e.dec = nd
			if len(e.delivered) > k {
				e.delivered = e.delivered[:k]
			}
		} else if !isRepair && k > e.dec.K && e.dec.srcPresent == 0 {
			e.dec = NewFECGenerationDecoder(sym.GenID, k, now)
			e.delivered = make([]bool, k)
		} else {
			return nil, errors.New("plainudp/fec: mismatched K")
		}
	}
	e.lastAt = now

	// Deliver source symbol immediately (zero-latency fast path).
	if !isRepair && int(sym.Index) < k && !e.delivered[sym.Index] {
		e.delivered[sym.Index] = true
		cp := make([]byte, len(sym.Data))
		copy(cp, sym.Data)
		deliveries = append(deliveries, cp)
	}

	recovered, complete, err := e.dec.AddSymbol(sym)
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

// PendingHARQNacks returns bounded FrameHARQNack frame bodies for incomplete
// generations that have stalled for >= harqWait without exceeding maxRounds.
func (r *FECReceiver) PendingHARQNacks(now time.Time) [][]byte {
	if r == nil || !r.harqEnabled {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)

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
		if !e.nackSentAt.IsZero() && now.Sub(e.nackSentAt) < 35*time.Millisecond {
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
			delete(r.gens, gid)
			continue
		}
		keep = append(keep, gid)
	}
	r.order = keep
}
