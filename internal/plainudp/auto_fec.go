package plainudp

import (
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/violetaini/chitanda/internal/fec"
)

// ---- GF(256) arithmetic (polynomial 0x11d: x^8 + x^4 + x^3 + x^2 + 1) ----

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfInv(a byte) byte {
	if a == 0 {
		panic("gf256: division by zero")
	}
	return gfExp[255-int(gfLog[a])]
}

// cauchyCoeff returns the (repairIdx, srcIdx) entry of an MDS Cauchy matrix:
// 1 / ((K + repairIdx) ^ srcIdx), guaranteed invertible for any K x K submatrix
// as long as K + repairIdx < 256.
func cauchyCoeff(k, repairIdx, srcIdx int) byte {
	x := byte(k + repairIdx)
	y := byte(srcIdx)
	return gfInv(x ^ y)
}

func gfMulAddSlice(dst, src []byte, coeff byte) {
	fec.MulAdd(dst, src, coeff)
}

// ActiveFECKernel reports the SIMD GF(256) kernel active on this CPU
// (e.g. "gfni512", "gfni", "avx2", "ssse3", "neon-eor3", "neon", or "table").
func ActiveFECKernel() string {
	return fec.Kernel()
}

// ---- Systematic GF(256) Block/Streaming FEC + HARQ ----

const (
	MaxFECGenK   = 16
	MaxFECRepair = 24 // includes initial repairs + HARQ on-demand extra repairs
)

// FECSymbol is one encoded source (Index < K) or repair (Index >= K) packet
// belonging to generation GenID.
type FECSymbol struct {
	GenID uint32
	Index uint8 // 0..K-1 = source, K..K+MaxFECRepair-1 = Cauchy repair
	K     uint8 // total source packets in this generation
	Data  []byte
}

// EncodeFECBlock generates `repairs` systematic Cauchy repair symbols starting
// at repair offset `startRepairIdx` (0 for initial FEC, >= prior repairs for HARQ).
// Each source payload is length-prefixed internally (2B big-endian) so recovered
// packets restore exact variable lengths.
func EncodeFECBlock(genID uint32, sources [][]byte, startRepairIdx, repairs int) ([]FECSymbol, error) {
	k := len(sources)
	if k == 0 || k > MaxFECGenK {
		return nil, errors.New("plainudp/fec: invalid generation size")
	}
	if repairs <= 0 {
		return nil, nil
	}
	if startRepairIdx+repairs > MaxFECRepair {
		repairs = MaxFECRepair - startRepairIdx
		if repairs <= 0 {
			return nil, nil
		}
	}

	maxLen := 0
	framed := make([][]byte, k)
	for i, s := range sources {
		f := make([]byte, 2+len(s))
		binary.BigEndian.PutUint16(f[0:2], uint16(len(s)))
		copy(f[2:], s)
		framed[i] = f
		if len(f) > maxLen {
			maxLen = len(f)
		}
	}

	out := make([]FECSymbol, 0, repairs)
	for r := 0; r < repairs; r++ {
		rIdx := startRepairIdx + r
		parity := make([]byte, maxLen)
		for s := 0; s < k; s++ {
			c := cauchyCoeff(k, rIdx, s)
			gfMulAddSlice(parity, framed[s], c)
		}
		out = append(out, FECSymbol{
			GenID: genID,
			Index: uint8(k + rIdx),
			K:     uint8(k),
			Data:  parity,
		})
	}
	return out, nil
}

// FECGenerationDecoder collects source and repair symbols for one generation
// and reconstructs missing source payloads via GF(256) Gaussian elimination.
type FECGenerationDecoder struct {
	GenID     uint32
	K         int
	CreatedAt time.Time

	sources    [][]byte // index 0..K-1 (nil if missing)
	repairs    map[int][]byte
	srcPresent int
	maxLen     int
	decoded    bool
}

// NewFECGenerationDecoder creates a decoder for a generation of K source symbols.
func NewFECGenerationDecoder(genID uint32, k int, now time.Time) *FECGenerationDecoder {
	return &FECGenerationDecoder{
		GenID:     genID,
		K:         k,
		CreatedAt: now,
		sources:   make([][]byte, k),
		repairs:   make(map[int][]byte),
	}
}

// MissingCount returns how many additional symbols are needed to decode.
func (d *FECGenerationDecoder) MissingCount() int {
	have := d.srcPresent + len(d.repairs)
	if have >= d.K {
		return 0
	}
	return d.K - have
}

// AddSymbol inserts a source or repair symbol. When enough symbols are present,
// it returns all newly recovered (previously missing) source payloads indexed
// by their source index.
func (d *FECGenerationDecoder) AddSymbol(sym FECSymbol) (recovered map[int][]byte, complete bool, err error) {
	if int(sym.K) != d.K || d.K <= 0 || d.K > MaxFECGenK {
		return nil, d.decoded, errors.New("plainudp/fec: mismatched K")
	}
	idx := int(sym.Index)
	if idx < d.K {
		if d.sources[idx] == nil {
			f := make([]byte, 2+len(sym.Data))
			binary.BigEndian.PutUint16(f[0:2], uint16(len(sym.Data)))
			copy(f[2:], sym.Data)
			d.sources[idx] = f
			d.srcPresent++
			if len(f) > d.maxLen {
				d.maxLen = len(f)
			}
		}
		if d.srcPresent == d.K {
			d.decoded = true
			return nil, true, nil
		}
	} else {
		rIdx := idx - d.K
		if _, exists := d.repairs[rIdx]; !exists {
			cp := make([]byte, len(sym.Data))
			copy(cp, sym.Data)
			d.repairs[rIdx] = cp
			if len(cp) > d.maxLen {
				d.maxLen = len(cp)
			}
		}
	}

	if d.decoded || d.srcPresent+len(d.repairs) < d.K {
		return nil, d.decoded, nil
	}
	rec, err := d.solve()
	if err != nil {
		return nil, false, err
	}
	d.decoded = true
	return rec, true, nil
}

func (d *FECGenerationDecoder) solve() (map[int][]byte, error) {
	missing := make([]int, 0, d.K-d.srcPresent)
	for i := 0; i < d.K; i++ {
		if d.sources[i] == nil {
			missing = append(missing, i)
		}
	}
	m := len(missing)
	if m == 0 {
		return nil, nil
	}

	// Build m x m linear system A * X_missing = RHS over GF(256).
	mat := make([][]byte, m)
	rhs := make([][]byte, m)
	row := 0
	for rIdx, rData := range d.repairs {
		if row >= m {
			break
		}
		rhsRow := make([]byte, d.maxLen)
		copy(rhsRow, rData)
		// Subtract contributions of already-known source symbols.
		for s := 0; s < d.K; s++ {
			if d.sources[s] != nil {
				c := cauchyCoeff(d.K, rIdx, s)
				gfMulAddSlice(rhsRow, d.sources[s], c)
			}
		}
		matRow := make([]byte, m)
		for col, s := range missing {
			matRow[col] = cauchyCoeff(d.K, rIdx, s)
		}
		mat[row] = matRow
		rhs[row] = rhsRow
		row++
	}
	if row < m {
		return nil, errors.New("plainudp/fec: insufficient repair rows")
	}

	// Gauss-Jordan elimination over GF(256).
	for col := 0; col < m; col++ {
		pivot := -1
		for r := col; r < m; r++ {
			if mat[r][col] != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			return nil, errors.New("plainudp/fec: singular decode matrix")
		}
		if pivot != col {
			mat[col], mat[pivot] = mat[pivot], mat[col]
			rhs[col], rhs[pivot] = rhs[pivot], rhs[col]
		}
		inv := gfInv(mat[col][col])
		if inv != 1 {
			for j := col; j < m; j++ {
				mat[col][j] = gfMul(mat[col][j], inv)
			}
			for j := range rhs[col] {
				rhs[col][j] = gfMul(rhs[col][j], inv)
			}
		}
		for r := 0; r < m; r++ {
			if r == col || mat[r][col] == 0 {
				continue
			}
			factor := mat[r][col]
			for j := col; j < m; j++ {
				mat[r][j] ^= gfMul(factor, mat[col][j])
			}
			gfMulAddSlice(rhs[r], rhs[col], factor)
		}
	}

	recovered := make(map[int][]byte, m)
	for i, srcIdx := range missing {
		raw := rhs[i]
		if len(raw) < 2 {
			return nil, errors.New("plainudp/fec: truncated recovered frame")
		}
		origLen := int(binary.BigEndian.Uint16(raw[0:2]))
		if 2+origLen > len(raw) {
			return nil, errors.New("plainudp/fec: invalid recovered payload length")
		}
		out := make([]byte, origLen)
		copy(out, raw[2:2+origLen])
		d.sources[srcIdx] = raw[:2+origLen]
		d.srcPresent++
		recovered[srcIdx] = out
	}
	return recovered, nil
}

// ---- Intelligent Auto-Detecting FEC Controller (fec: auto) ----

// FECMode selects manual off, manual on, or intelligent auto-detection.
type FECMode int

const (
	FECModeAuto FECMode = iota // Default: 0% overhead on clean link, auto-scales on loss/burst, auto-recovers
	FECModeOff                 // Always 0 repairs
	FECModeOn                  // Always at least 1 repair per generation
)

// FECState reports whether the auto-detector considers the link clean or degraded.
type FECState int

const (
	FECStateCalm   FECState = iota // Link healthy -> 0 repairs (zero bandwidth/CPU overhead)
	FECStateActive                 // Loss/burst/jitter detected -> adaptive GF(256) + HARQ engaged
)

func (s FECState) String() string {
	if s == FECStateActive {
		return "ACTIVE"
	}
	return "CALM"
}

// AutoFECConfig tunes the intelligent FEC & HARQ controller.
type AutoFECConfig struct {
	Mode             FECMode
	GenK             int           // Source packets per generation (default 12)
	MaxRedundancy    int           // Max repairs per generation (default GenK)
	ActivateLoss     float64       // Loss rate that wakes FEC from CALM (default 0.005 = 0.5%)
	RecoverLoss      float64       // Loss rate below which FEC decays back to CALM (default 0.003 = 0.3%)
	RecoveryHold     time.Duration // Clean duration required before returning to 0% overhead (default 8s)
	ResidualTarget   float64       // Target unrecovered packet fraction (default 1e-3 = 0.1%)
	EnableHARQ       bool          // Enable bounded on-demand HARQ NACKs when Active
}

func (c AutoFECConfig) withDefaults() AutoFECConfig {
	if c.GenK <= 0 || c.GenK > MaxFECGenK {
		c.GenK = 12
	}
	if c.MaxRedundancy <= 0 || c.MaxRedundancy > c.GenK {
		c.MaxRedundancy = c.GenK
	}
	if c.ActivateLoss <= 0 {
		c.ActivateLoss = 0.005
	}
	if c.RecoverLoss <= 0 {
		c.RecoverLoss = 0.003
	}
	if c.RecoveryHold <= 0 {
		c.RecoveryHold = 8 * time.Second
	}
	if c.ResidualTarget <= 0 {
		c.ResidualTarget = 1e-3
	}
	return c
}

// LinkTelemetry is one observation window fed to AutoFECController.
type LinkTelemetry struct {
	ObservedPackets int           // Total expected packets in window
	LostPackets     int           // Missing packets in window
	MaxBurstLoss    int           // Longest run of consecutive lost packets
	Jitter          time.Duration // Measured arrival jitter
	Now             time.Time
}

// FECDecision is the controller's live output for the sender & receiver.
type FECDecision struct {
	State       FECState
	Repairs     int     // 0 when CALM; 1..MaxRedundancy when ACTIVE
	HARQEnabled bool    // True when ACTIVE and EnableHARQ is set
	LossUpper   float64 // 95% Wilson upper loss bound
}

// AutoFECController implements intelligent zero-waste adaptive FEC + HARQ.
type AutoFECController struct {
	mu          sync.Mutex
	cfg         AutoFECConfig
	state       FECState
	repairs     int
	cleanSince  time.Time
	ewmaLoss    float64
	lastUpdated time.Time
}

// NewAutoFECController constructs an intelligent auto-detecting FEC controller.
func NewAutoFECController(cfg AutoFECConfig) *AutoFECController {
	cfg = cfg.withDefaults()
	st := FECStateCalm
	rep := 0
	if cfg.Mode == FECModeOn {
		st = FECStateActive
		rep = 1
	}
	return &AutoFECController{
		cfg:     cfg,
		state:   st,
		repairs: rep,
	}
}

// Update ingests recent link telemetry and returns the updated FEC/HARQ decision.
func (a *AutoFECController) Update(t LinkTelemetry) FECDecision {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.cfg.Mode == FECModeOff {
		return FECDecision{State: FECStateCalm, Repairs: 0, HARQEnabled: false}
	}

	now := t.Now
	if now.IsZero() {
		now = time.Now()
	}

	loss := 0.0
	if t.ObservedPackets > 0 {
		loss = float64(t.LostPackets) / float64(t.ObservedPackets)
		if loss > 1 {
			loss = 1
		}
	}
	if a.lastUpdated.IsZero() {
		a.ewmaLoss = loss
	} else {
		// Fast attack (alpha=0.5 on rising loss), gentle decay (alpha=0.25 on falling loss).
		alpha := 0.25
		if loss > a.ewmaLoss {
			alpha = 0.5
		}
		a.ewmaLoss = alpha*loss + (1-alpha)*a.ewmaLoss
	}
	a.lastUpdated = now

	lossUpper := wilsonUpper95(max(loss, a.ewmaLoss), t.ObservedPackets)
	degraded := loss >= a.cfg.ActivateLoss || a.ewmaLoss >= a.cfg.ActivateLoss || t.MaxBurstLoss >= 2

	if a.cfg.Mode == FECModeOn {
		a.state = FECStateActive
		r := repairsForTail(lossUpper, a.cfg.GenK, a.cfg.ResidualTarget, 1, a.cfg.MaxRedundancy)
		if t.MaxBurstLoss > r {
			r = min(t.MaxBurstLoss, a.cfg.MaxRedundancy)
		}
		a.repairs = r
		return FECDecision{State: a.state, Repairs: a.repairs, HARQEnabled: a.cfg.EnableHARQ, LossUpper: lossUpper}
	}

	// Intelligent Auto mode:
	switch a.state {
	case FECStateCalm:
		if degraded {
			a.state = FECStateActive
			a.cleanSince = time.Time{}
			r := repairsForTail(lossUpper, a.cfg.GenK, a.cfg.ResidualTarget, 1, a.cfg.MaxRedundancy)
			if t.MaxBurstLoss > r {
				r = min(t.MaxBurstLoss, a.cfg.MaxRedundancy)
			}
			a.repairs = r
		} else {
			a.repairs = 0
		}
	case FECStateActive:
		if loss <= a.cfg.RecoverLoss && a.ewmaLoss <= a.cfg.RecoverLoss && t.MaxBurstLoss == 0 {
			if a.cleanSince.IsZero() {
				a.cleanSince = now
			}
			if now.Sub(a.cleanSince) >= a.cfg.RecoveryHold {
				// Decay smoothly back to 0% overhead once link is stably clean.
				if a.repairs <= 1 {
					a.state = FECStateCalm
					a.repairs = 0
				} else {
					a.repairs /= 2
					a.cleanSince = now
				}
			}
		} else {
			a.cleanSince = time.Time{}
			r := repairsForTail(lossUpper, a.cfg.GenK, a.cfg.ResidualTarget, 1, a.cfg.MaxRedundancy)
			if t.MaxBurstLoss > r {
				r = min(t.MaxBurstLoss, a.cfg.MaxRedundancy)
			}
			a.repairs = r
		}
	}

	return FECDecision{
		State:       a.state,
		Repairs:     a.repairs,
		HARQEnabled: a.state == FECStateActive && a.cfg.EnableHARQ,
		LossUpper:   lossUpper,
	}
}

// wilsonUpper95 computes the one-sided 95% Wilson upper confidence bound (z=1.645).
func wilsonUpper95(p float64, n int) float64 {
	if n <= 0 {
		return p
	}
	if p < 0 {
		p = 0
	}
	if p > 1 {
		p = 1
	}
	const z = 1.645
	nf := float64(n)
	z2 := z * z
	denom := 1 + z2/nf
	center := p + z2/(2*nf)
	margin := z * math.Sqrt((p*(1-p)+z2/(4*nf))/nf)
	u := (center + margin) / denom
	if u > 1 {
		u = 1
	}
	return u
}

// repairsForTail returns the smallest R in [minR, maxR] such that P(Binomial(K+R, p) > R) <= target.
func repairsForTail(p float64, k int, target float64, minR, maxR int) int {
	if minR < 1 {
		minR = 1
	}
	if maxR < minR {
		maxR = minR
	}
	if p <= 0 {
		return minR
	}
	if p >= 0.85 {
		return maxR
	}
	for r := minR; r <= maxR; r++ {
		n := k + r
		// Compute P(losses > r) = 1 - sum_{i=0..r} C(n,i) p^i (1-p)^(n-i)
		cdf := 0.0
		log1mp := math.Log(1 - p)
		logp := math.Log(p)
		for i := 0; i <= r; i++ {
			logComb := logFact(n) - logFact(i) - logFact(n-i)
			cdf += math.Exp(logComb + float64(i)*logp + float64(n-i)*log1mp)
		}
		if 1-cdf <= target {
			return r
		}
	}
	return maxR
}

func logFact(n int) float64 {
	v, _ := math.Lgamma(float64(n + 1))
	return v
}

// ---- Bounded Receiver Reorder Buffer ----

// ReorderBuffer holds out-of-order packets briefly so FEC-recovered or reordered
// packets are delivered in monotonic sequence order.
type ReorderBuffer struct {
	mu       sync.Mutex
	nextSeq  uint64
	inited   bool
	hold     time.Duration
	maxSlots int
	slots    map[uint64]reorderEntry
}

type reorderEntry struct {
	data      []byte
	arrivedAt time.Time
}

// NewReorderBuffer creates a receiver reorder buffer (default 35ms hold, 256 slots).
func NewReorderBuffer(hold time.Duration, maxSlots int) *ReorderBuffer {
	if hold <= 0 {
		hold = 35 * time.Millisecond
	}
	if maxSlots <= 0 {
		maxSlots = 256
	}
	return &ReorderBuffer{
		hold:     hold,
		maxSlots: maxSlots,
		slots:    make(map[uint64]reorderEntry, 32),
	}
}

// Push inserts (seq, data) and returns any packets now ready for in-order delivery.
func (rb *ReorderBuffer) Push(seq uint64, data []byte, now time.Time) [][]byte {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	if !rb.inited {
		rb.inited = true
		rb.nextSeq = seq + 1
		return [][]byte{data}
	}
	if seq < rb.nextSeq {
		// Late arrival (e.g. from HARQ): still deliver immediately (late beats never for UDP/inner TCP).
		return [][]byte{data}
	}
	if seq == rb.nextSeq {
		out := [][]byte{data}
		rb.nextSeq++
		for {
			e, ok := rb.slots[rb.nextSeq]
			if !ok {
				break
			}
			delete(rb.slots, rb.nextSeq)
			out = append(out, e.data)
			rb.nextSeq++
		}
		return out
	}

	// Ahead of expected seq: buffer until gap fills or hold expires.
	if len(rb.slots) < rb.maxSlots {
		rb.slots[seq] = reorderEntry{data: data, arrivedAt: now}
	} else {
		// Buffer full: force flush up to seq so we never deadlock.
		return rb.flushExpiredLocked(now.Add(rb.hold + time.Millisecond))
	}
	return rb.flushExpiredLocked(now)
}

// FlushExpired releases any buffered packets whose gap has waited longer than hold.
func (rb *ReorderBuffer) FlushExpired(now time.Time) [][]byte {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.flushExpiredLocked(now)
}

func (rb *ReorderBuffer) flushExpiredLocked(now time.Time) [][]byte {
	if len(rb.slots) == 0 {
		return nil
	}
	var earliestSeq uint64
	var earliestTime time.Time
	for seq, e := range rb.slots {
		if earliestTime.IsZero() || seq < earliestSeq {
			earliestSeq = seq
			earliestTime = e.arrivedAt
		}
	}
	if now.Sub(earliestTime) < rb.hold {
		return nil
	}
	// Advance past the timed-out gap and drain contiguous buffered packets.
	rb.nextSeq = earliestSeq
	var out [][]byte
	for {
		e, ok := rb.slots[rb.nextSeq]
		if !ok {
			break
		}
		delete(rb.slots, rb.nextSeq)
		out = append(out, e.data)
		rb.nextSeq++
	}
	return out
}
