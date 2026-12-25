package bbr

import (
	"math"
	"time"
)

// Mode represents the BBR congestion control state machine phase.
type Mode int

const (
	ModeStartup Mode = iota
	ModeDrain
	ModeProbeBW
	ModeProbeRTT
)

func (m Mode) String() string {
	switch m {
	case ModeStartup:
		return "STARTUP"
	case ModeDrain:
		return "DRAIN"
	case ModeProbeBW:
		return "PROBE_BW"
	case ModeProbeRTT:
		return "PROBE_RTT"
	default:
		return "UNKNOWN"
	}
}

const (
	// HighGain = 2 / ln(2) ~= 2.88539: doubles sending rate each RTT in Startup.
	highGain     = 2.8853900817779268
	drainGain    = 1.0 / highGain
	probeBWGain  = 2.0
	probeRTTCwnd = 4 // packets

	btlBwFilterLen      = 10 // rounds
	rtPropFilterLen     = 10 * time.Second
	probeRTTDuration    = 200 * time.Millisecond
	fullBwThresh        = 1.25
	fullBwRounds        = 3
	lossThreshBBRv2     = 0.20 // only cap inflight if round loss >= 20%
	lossBackoffBeta     = 0.85
	defaultInitialRTT   = 100 * time.Millisecond
	defaultMinBandwidth = 128 * 1024 // 128 KB/s floor so pacing never stalls
)

var probeBWPacingGains = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

// maxFilter implements Kathleen Nichols' 3-point windowed maximum filter over rounds.
type maxFilter struct {
	window uint64
	best   [3]bwSample
}

type bwSample struct {
	val   float64 // bytes/sec
	round uint64
}

func newMaxFilter(window uint64) maxFilter {
	return maxFilter{window: window}
}

func (f *maxFilter) reset(val float64, round uint64) {
	s := bwSample{val: val, round: round}
	f.best = [3]bwSample{s, s, s}
}

func (f *maxFilter) get() float64 {
	return f.best[0].val
}

func (f *maxFilter) update(val float64, round uint64) float64 {
	if val >= f.best[0].val || round-f.best[2].round > f.window {
		f.reset(val, round)
		return f.best[0].val
	}
	if val >= f.best[1].val {
		f.best[1] = bwSample{val: val, round: round}
		f.best[2] = f.best[1]
	} else if val >= f.best[2].val {
		f.best[2] = bwSample{val: val, round: round}
	}
	dt := round - f.best[0].round
	if dt > f.window {
		f.best[0] = f.best[1]
		f.best[1] = f.best[2]
		f.best[2] = bwSample{val: val, round: round}
		if round-f.best[0].round > f.window {
			f.best[0] = f.best[1]
			f.best[1] = f.best[2]
		}
	} else if f.best[1].round == f.best[0].round && dt > f.window/4 {
		f.best[2] = bwSample{val: val, round: round}
		f.best[1] = f.best[2]
	} else if f.best[2].round == f.best[1].round && dt > f.window/2 {
		f.best[2] = bwSample{val: val, round: round}
	}
	return f.best[0].val
}

type sentInfo struct {
	sentTime      time.Time
	firstSentTime time.Time
	delivered     uint64
	deliveredTime time.Time
	bytes         uint64
	appLimited    bool
}

// Controller is a standalone, loss-insensitive BBR congestion controller
// (BBRv1 state machine with BBRv2 extreme-loss safety guard). It can be used
// directly in unit tests/simulations and wrapped by quic-go's SendAlgorithm.
type Controller struct {
	mode            Mode
	maxDatagramSize uint64
	cwnd            uint64
	minCwnd         uint64
	maxCwnd         uint64
	pacingGain      float64
	cwndGain        float64

	// Delivery rate estimator
	delivered        uint64
	deliveredTime    time.Time
	firstSentTime    time.Time
	lastSentPacket   uint64
	lastAckedPacket  uint64
	appLimitedUntil  uint64
	sentHistory      map[uint64]sentInfo
	maxHistoryEntries int

	// Bandwidth & RTT filters
	roundCount        uint64
	nextRoundDeliver  uint64
	bwFilter          maxFilter
	minRTT            time.Duration
	minRTTStamp       time.Time
	probeRTTDoneStamp time.Time
	probeRTTRoundDone bool

	// Startup full-bandwidth detection
	fullBwReached bool
	fullBw        float64
	fullBwCount   int

	// ProbeBW cycle
	cycleIdx   int
	cycleStamp time.Time

	// Recovery & BBRv2 extreme-loss safety guard
	inRecovery       bool
	recoveryEndPkt   uint64
	roundAckedBytes  uint64
	roundLostBytes   uint64
	inflightHi       uint64
}

// New creates a BBR Controller for the given maximum datagram size (e.g. 1200..1452).
func New(maxDatagramSize uint64) *Controller {
	if maxDatagramSize < 1200 {
		maxDatagramSize = 1200
	}
	initCwnd := 32 * maxDatagramSize
	c := &Controller{
		mode:              ModeStartup,
		maxDatagramSize:   maxDatagramSize,
		cwnd:              initCwnd,
		minCwnd:           probeRTTCwnd * maxDatagramSize,
		maxCwnd:           65536 * maxDatagramSize,
		pacingGain:        highGain,
		cwndGain:          highGain,
		bwFilter:          newMaxFilter(btlBwFilterLen),
		sentHistory:       make(map[uint64]sentInfo, 256),
		maxHistoryEntries: 8192,
	}
	return c
}

// Mode returns the current BBR state.
func (c *Controller) Mode() Mode { return c.mode }

// InSlowStart reports whether BBR is still in Startup.
func (c *Controller) InSlowStart() bool { return c.mode == ModeStartup }

// InRecovery reports whether BBR is currently in packet-conservation recovery.
func (c *Controller) InRecovery() bool { return c.inRecovery }

// CongestionWindow returns the current congestion window in bytes.
func (c *Controller) CongestionWindow() uint64 { return c.cwnd }

// BottleneckBandwidth returns the filtered max delivery rate in bytes/sec.
func (c *Controller) BottleneckBandwidth() float64 { return c.bwFilter.get() }

// MinRTT returns the filtered propagation RTT.
func (c *Controller) MinRTT() time.Duration { return c.minRTT }

// PacingRate returns the current target pacing rate in bytes/sec.
func (c *Controller) PacingRate(fallbackRTT time.Duration) float64 {
	bw := c.bwFilter.get()
	if bw <= 0 {
		rtt := c.effectiveRTT(fallbackRTT)
		bw = float64(c.cwnd) / rtt.Seconds()
	}
	rate := bw * c.pacingGain
	if rate < defaultMinBandwidth {
		rate = defaultMinBandwidth
	}
	return rate
}

func (c *Controller) effectiveRTT(fallback time.Duration) time.Duration {
	if c.minRTT > 0 {
		return c.minRTT
	}
	if fallback > 0 {
		return fallback
	}
	return defaultInitialRTT
}

// SetMaxDatagramSize updates the MTU/max packet size.
func (c *Controller) SetMaxDatagramSize(s uint64) {
	if s < 1200 {
		s = 1200
	}
	c.maxDatagramSize = s
	c.minCwnd = probeRTTCwnd * s
	if c.cwnd < c.minCwnd {
		c.cwnd = c.minCwnd
	}
}

// CanSend reports whether bytesInFlight is below the current congestion window.
func (c *Controller) CanSend(bytesInFlight uint64) bool {
	return bytesInFlight < c.cwnd
}

// OnPacketSent records transmission metadata for delivery-rate sampling.
func (c *Controller) OnPacketSent(now time.Time, bytesInFlight, packetNumber, bytes uint64, retransmittable bool) {
	if !retransmittable {
		return
	}
	if bytesInFlight == 0 {
		c.firstSentTime = now
		c.deliveredTime = now
	}
	if packetNumber > c.lastSentPacket {
		c.lastSentPacket = packetNumber
	}
	if bytesInFlight+bytes < c.cwnd {
		c.appLimitedUntil = c.delivered + bytesInFlight + bytes
	}
	if len(c.sentHistory) >= c.maxHistoryEntries {
		// Evict oldest entries past lastAckedPacket to bound memory under extreme loss.
		for pn := range c.sentHistory {
			if pn <= c.lastAckedPacket {
				delete(c.sentHistory, pn)
			}
		}
		if len(c.sentHistory) >= c.maxHistoryEntries {
			clear(c.sentHistory)
		}
	}
	c.sentHistory[packetNumber] = sentInfo{
		sentTime:      now,
		firstSentTime: c.firstSentTime,
		delivered:     c.delivered,
		deliveredTime: c.deliveredTime,
		bytes:         bytes,
		appLimited:    c.appLimitedUntil > c.delivered,
	}
}

// OnPacketAcked updates delivery rate, RTT filter, BBR state machine, and CWND.
func (c *Controller) OnPacketAcked(now time.Time, packetNumber, ackedBytes, priorInFlight uint64, latestRTT time.Duration) {
	if packetNumber > c.lastAckedPacket {
		c.lastAckedPacket = packetNumber
	}
	c.delivered += ackedBytes
	c.roundAckedBytes += ackedBytes

	if c.inRecovery && packetNumber > c.recoveryEndPkt {
		c.inRecovery = false
	}

	info, hasInfo := c.sentHistory[packetNumber]
	if hasInfo {
		delete(c.sentHistory, packetNumber)
	}

	// Update round trip counter.
	roundStart := false
	if hasInfo && info.delivered >= c.nextRoundDeliver {
		c.nextRoundDeliver = c.delivered
		c.roundCount++
		roundStart = true
		c.onRoundEnd()
	}

	// Update delivery-rate bandwidth filter (RFC BBR rate sample).
	if hasInfo {
		deliveredDelta := c.delivered - info.delivered
		sendElapsed := info.sentTime.Sub(info.firstSentTime)
		ackElapsed := now.Sub(info.deliveredTime)
		interval := max(sendElapsed, ackElapsed)
		if interval > 0 && deliveredDelta > 0 {
			rate := float64(deliveredDelta) / interval.Seconds()
			if !info.appLimited || rate >= c.bwFilter.get() {
				c.bwFilter.update(rate, c.roundCount)
			}
		}
	}
	c.deliveredTime = now
	if hasInfo {
		c.firstSentTime = info.sentTime
	}

	// Update minRTT filter (10s window).
	rttSample := latestRTT
	if rttSample <= 0 && hasInfo {
		rttSample = now.Sub(info.sentTime)
	}
	if rttSample > 0 {
		c.updateMinRTT(now, rttSample, priorInFlight)
	}

	// Advance state machine.
	c.checkFullBwReached(roundStart)
	c.checkDrain(priorInFlight)
	c.updateCyclePhase(now, priorInFlight, roundStart)
	c.updateProbeRTT(now, priorInFlight, roundStart)
	c.updateCwnd(ackedBytes, priorInFlight)
}

func (c *Controller) onRoundEnd() {
	total := c.roundAckedBytes + c.roundLostBytes
	if total >= 8*c.maxDatagramSize {
		lossRate := float64(c.roundLostBytes) / float64(total)
		if lossRate >= lossThreshBBRv2 {
			// BBRv2-style safety guard: only gently trim inflightHi when loss
			// exceeds 20% over an entire round, preventing carrier policing.
			capTarget := uint64(float64(c.cwnd) * lossBackoffBeta)
			if capTarget < c.minCwnd {
				capTarget = c.minCwnd
			}
			if c.inflightHi == 0 || capTarget < c.inflightHi {
				c.inflightHi = capTarget
			}
		} else if lossRate < 0.05 && c.inflightHi > 0 {
			// Path recovered: gently lift cap and release once above target.
			c.inflightHi = uint64(float64(c.inflightHi) * 1.15)
			if c.inflightHi > c.bdp(probeBWGain)*2 {
				c.inflightHi = 0
			}
		}
	}
	c.roundAckedBytes = 0
	c.roundLostBytes = 0
}

func (c *Controller) updateMinRTT(now time.Time, rtt time.Duration, priorInFlight uint64) {
	if c.minRTT == 0 || rtt <= c.minRTT || now.Sub(c.minRTTStamp) > rtPropFilterLen {
		expired := c.minRTT > 0 && now.Sub(c.minRTTStamp) > rtPropFilterLen && rtt > c.minRTT
		if !expired {
			c.minRTT = rtt
			c.minRTTStamp = now
			return
		}
		// Enter ProbeRTT to measure true queue-free propagation RTT.
		if c.mode != ModeProbeRTT && priorInFlight > c.minCwnd {
			c.mode = ModeProbeRTT
			c.pacingGain = 1.0
			c.cwndGain = 1.0
			c.probeRTTDoneStamp = time.Time{}
			c.probeRTTRoundDone = false
		}
		c.minRTT = rtt
		c.minRTTStamp = now
	}
}

func (c *Controller) checkFullBwReached(roundStart bool) {
	if c.fullBwReached || !roundStart {
		return
	}
	bw := c.bwFilter.get()
	if bw >= c.fullBw*fullBwThresh {
		c.fullBw = bw
		c.fullBwCount = 0
		return
	}
	c.fullBwCount++
	if c.fullBwCount >= fullBwRounds {
		c.fullBwReached = true
	}
}

func (c *Controller) checkDrain(priorInFlight uint64) {
	if c.mode == ModeStartup && c.fullBwReached {
		c.mode = ModeDrain
		c.pacingGain = drainGain
		c.cwndGain = highGain
	}
	if c.mode == ModeDrain && priorInFlight <= c.bdp(1.0) {
		c.enterProbeBW()
	}
}

func (c *Controller) enterProbeBW() {
	c.mode = ModeProbeBW
	c.cwndGain = probeBWGain
	c.cycleIdx = 0
	c.pacingGain = probeBWPacingGains[0]
	c.cycleStamp = c.deliveredTime
}

func (c *Controller) updateCyclePhase(now time.Time, priorInFlight uint64, roundStart bool) {
	if c.mode != ModeProbeBW {
		return
	}
	rtt := c.effectiveRTT(0)
	if !c.cycleStamp.IsZero() && now.Sub(c.cycleStamp) < rtt {
		return
	}
	// If pacingGain < 1 (draining) and we've already drained below 1x BDP, advance early.
	if c.pacingGain < 1.0 && priorInFlight <= c.bdp(1.0) {
		c.advanceCycle(now)
		return
	}
	if roundStart || c.cycleStamp.IsZero() || now.Sub(c.cycleStamp) >= rtt {
		c.advanceCycle(now)
	}
}

func (c *Controller) advanceCycle(now time.Time) {
	c.cycleIdx = (c.cycleIdx + 1) % len(probeBWPacingGains)
	c.pacingGain = probeBWPacingGains[c.cycleIdx]
	c.cycleStamp = now
}

func (c *Controller) updateProbeRTT(now time.Time, priorInFlight uint64, roundStart bool) {
	if c.mode != ModeProbeRTT {
		return
	}
	if c.probeRTTDoneStamp.IsZero() {
		if priorInFlight <= c.minCwnd {
			c.probeRTTDoneStamp = now.Add(probeRTTDuration)
			c.probeRTTRoundDone = false
		}
		return
	}
	if roundStart {
		c.probeRTTRoundDone = true
	}
	if c.probeRTTRoundDone && !now.Before(c.probeRTTDoneStamp) {
		c.minRTTStamp = now
		if c.fullBwReached {
			c.enterProbeBW()
		} else {
			c.mode = ModeStartup
			c.pacingGain = highGain
			c.cwndGain = highGain
		}
	}
}

func (c *Controller) bdp(gain float64) uint64 {
	bw := c.bwFilter.get()
	if bw <= 0 || c.minRTT <= 0 {
		return c.cwnd
	}
	val := math.Ceil(bw * c.minRTT.Seconds() * gain)
	if val < float64(c.minCwnd) {
		return c.minCwnd
	}
	if val > float64(c.maxCwnd) {
		return c.maxCwnd
	}
	return uint64(val)
}

func (c *Controller) updateCwnd(ackedBytes, priorInFlight uint64) {
	if c.mode == ModeProbeRTT {
		c.cwnd = c.minCwnd
		return
	}
	target := c.bdp(c.cwndGain)
	// Add 3 * maxDatagramSize quantum for ACK aggregation / GSO bursts.
	target += 3 * c.maxDatagramSize
	if c.inflightHi > 0 && target > c.inflightHi {
		target = c.inflightHi
	}
	if target < c.minCwnd {
		target = c.minCwnd
	}
	if target > c.maxCwnd {
		target = c.maxCwnd
	}

	if c.fullBwReached {
		c.cwnd = min(c.cwnd+ackedBytes, target)
	} else if c.cwnd < target || c.delivered < 32*c.maxDatagramSize {
		c.cwnd += ackedBytes
	}
	if c.cwnd < c.minCwnd {
		c.cwnd = c.minCwnd
	}
	if c.cwnd > c.maxCwnd {
		c.cwnd = c.maxCwnd
	}
	// Never shrink below minCwnd even in ProbeBW transitions.
	_ = priorInFlight
}

// OnCongestionEvent handles packet loss WITHOUT collapsing BtlBw (key BBR advantage over Cubic/Reno).
func (c *Controller) OnCongestionEvent(packetNumber, lostBytes, priorInFlight uint64) {
	delete(c.sentHistory, packetNumber)
	c.roundLostBytes += lostBytes
	if !c.inRecovery {
		c.inRecovery = true
		c.recoveryEndPkt = c.lastSentPacket
	}
	// Packet conservation: do NOT halve btlBw or cwnd on random loss.
	// Keep cwnd >= max(minCwnd, bdp(1.0)) so pacing continues smoothly.
	floor := max(c.minCwnd, c.bdp(1.0))
	if priorInFlight > lostBytes {
		conserved := priorInFlight - lostBytes + c.maxDatagramSize
		if conserved > floor {
			floor = conserved
		}
	}
	if c.inflightHi > 0 && floor > c.inflightHi {
		floor = c.inflightHi
	}
	if c.cwnd < floor {
		c.cwnd = floor
	}
}

// OnRetransmissionTimeout resets recovery gracefully without destroying learned BtlBw.
func (c *Controller) OnRetransmissionTimeout(packetsRetransmitted bool) {
	if !packetsRetransmitted {
		return
	}
	c.inRecovery = false
	// Keep at least 1x BDP / 2 or minCwnd so a transient burst doesn't starve the link.
	target := max(c.minCwnd, c.bdp(0.5))
	if c.cwnd > target {
		c.cwnd = target
	}
}
