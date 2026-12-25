package plainudp

import (
	"encoding/binary"
	"math"
	"net"
	"sync"
	"time"
)

// PathCandidate represents one candidate UDP destination (e.g. one port in a
// server port range 40000-40015, or an alternate relay IP).
type PathCandidate struct {
	ID   uint8
	Addr *net.UDPAddr
}

// PathMetrics holds the live one-way queue delay, RTT, and loss statistics for a path.
type PathMetrics struct {
	ID             uint8
	Addr           *net.UDPAddr
	ProbesSent     uint64
	ProbesReceived uint64
	EWMAOneWayMs   float64 // One-way queue delay above baseline (clock-skew invariant!)
	EWMARTTMs      float64
	LossRate       float64
	Score          float64 // Lower is better
	LastSeen       time.Time

	minOWDOffsetNs int64
	hasOWDBase     bool
}

// PathSelector performs multi-port / multi-path one-way scoring with hysteresis
// and supports 0-RTT seamless session migration across server ports.
type PathSelector struct {
	mu             sync.Mutex
	paths          []*PathMetrics
	activeIdx      int
	betterStreak   int
	bestCandidate  int
	switchMargin   float64       // Candidate must beat active by >=20% (default 0.20)
	requiredStreak int           // Consecutive wins before migrating (default 2)
	silentTimeout  time.Duration // Immediate failover if active silent this long (default 4s)
	migrations     uint64
}

// NewPathSelector initializes a multi-port path selector over candidates.
func NewPathSelector(candidates []PathCandidate) *PathSelector {
	paths := make([]*PathMetrics, 0, len(candidates))
	for _, c := range candidates {
		paths = append(paths, &PathMetrics{
			ID:    c.ID,
			Addr:  c.Addr,
			Score: 1000, // Neutral unprobed score
		})
	}
	return &PathSelector{
		paths:          paths,
		activeIdx:      0,
		bestCandidate:  -1,
		switchMargin:   0.20,
		requiredStreak: 2,
		silentTimeout:  4 * time.Second,
	}
}

// Active returns the currently selected path address and ID.
func (ps *PathSelector) Active() (PathCandidate, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if len(ps.paths) == 0 {
		return PathCandidate{}, false
	}
	p := ps.paths[ps.activeIdx]
	return PathCandidate{ID: p.ID, Addr: p.Addr}, true
}

// Migrations returns the total number of seamless path migrations performed.
func (ps *PathSelector) Migrations() uint64 {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.migrations
}

// RecordProbeSent records that a PathProbe was sent on pathID.
func (ps *PathSelector) RecordProbeSent(pathID uint8) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.paths {
		if p.ID == pathID {
			p.ProbesSent++
			p.recomputeScore()
			return
		}
	}
}

// RecordProbePong ingests a PathPong response:
//   - clientSendNano: client timestamp echoed by server
//   - serverRecvNano: server monotonic/wall timestamp when probe arrived
//   - clientRecvNano: client timestamp when pong arrived
//
// Because `serverRecvNano - clientSendNano` shifts by an unknown constant clock
// offset Δ between client and server, subtracting the path's minimum observed
// offset yields true clock-skew-invariant **one-way queue delay** (OWD jitter)!
func (ps *PathSelector) RecordProbePong(pathID uint8, clientSendNano, serverRecvNano, clientRecvNano int64, now time.Time) (migrated bool, newActive PathCandidate) {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	var target *PathMetrics
	for _, p := range ps.paths {
		if p.ID == pathID {
			target = p
			break
		}
	}
	if target == nil {
		return false, PathCandidate{}
	}

	target.ProbesReceived++
	target.LastSeen = now

	rttMs := float64(clientRecvNano-clientSendNano) / 1e6
	if rttMs < 0 {
		rttMs = 0
	}
	rawOWD := serverRecvNano - clientSendNano
	if !target.hasOWDBase || rawOWD < target.minOWDOffsetNs {
		target.minOWDOffsetNs = rawOWD
		target.hasOWDBase = true
	}
	owdQueueMs := float64(rawOWD-target.minOWDOffsetNs) / 1e6

	if target.ProbesReceived == 1 {
		target.EWMARTTMs = rttMs
		target.EWMAOneWayMs = owdQueueMs
	} else {
		target.EWMARTTMs = 0.25*rttMs + 0.75*target.EWMARTTMs
		target.EWMAOneWayMs = 0.30*owdQueueMs + 0.70*target.EWMAOneWayMs
	}
	target.recomputeScore()

	return ps.evaluateMigrationLocked(now)
}

// RecordProbeLoss explicitly penalizes a timed-out probe on pathID and evaluates failover.
func (ps *PathSelector) RecordProbeLoss(pathID uint8, now time.Time) (migrated bool, newActive PathCandidate) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.paths {
		if p.ID == pathID {
			// Ensure loss rate rises even if ProbesSent wasn't incremented externally.
			if p.ProbesSent <= p.ProbesReceived {
				p.ProbesSent = p.ProbesReceived + 1
			}
			p.recomputeScore()
			break
		}
	}
	return ps.evaluateMigrationLocked(now)
}

func (p *PathMetrics) recomputeScore() {
	if p.ProbesSent > 0 {
		lost := float64(0)
		if p.ProbesSent > p.ProbesReceived {
			lost = float64(p.ProbesSent - p.ProbesReceived)
		}
		p.LossRate = lost / float64(p.ProbesSent)
	}
	// Composite path cost (lower is better):
	// Heavy penalty on loss + one-way queue delay + base RTT.
	p.Score = p.LossRate*500.0 + p.EWMAOneWayMs*2.0 + p.EWMARTTMs*0.5
	if math.IsNaN(p.Score) || math.IsInf(p.Score, 0) {
		p.Score = 1000
	}
}

func (ps *PathSelector) evaluateMigrationLocked(now time.Time) (bool, PathCandidate) {
	if len(ps.paths) < 2 {
		return false, PathCandidate{}
	}
	active := ps.paths[ps.activeIdx]

	// Find lowest-scoring responsive candidate.
	bestIdx := ps.activeIdx
	bestScore := active.Score
	for i, p := range ps.paths {
		if p.ProbesReceived == 0 {
			continue
		}
		if p.Score < bestScore || (p.Score == bestScore && p.ProbesReceived > ps.paths[bestIdx].ProbesReceived) {
			bestScore = p.Score
			bestIdx = i
		}
	}

	if bestIdx == ps.activeIdx {
		ps.betterStreak = 0
		ps.bestCandidate = -1
		return false, PathCandidate{}
	}

	// Immediate failover if active path is silent or suffering severe loss (>10%).
	activeSilent := !active.LastSeen.IsZero() && now.Sub(active.LastSeen) >= ps.silentTimeout
	severeLoss := active.LossRate >= 0.10 && ps.paths[bestIdx].LossRate < active.LossRate*0.5
	marginMet := active.Score > 0 && (active.Score-bestScore)/active.Score >= ps.switchMargin

	if activeSilent || severeLoss {
		ps.activeIdx = bestIdx
		ps.betterStreak = 0
		ps.bestCandidate = -1
		ps.migrations++
		p := ps.paths[bestIdx]
		return true, PathCandidate{ID: p.ID, Addr: p.Addr}
	}

	if marginMet {
		if ps.bestCandidate == bestIdx {
			ps.betterStreak++
		} else {
			ps.bestCandidate = bestIdx
			ps.betterStreak = 1
		}
		if ps.betterStreak >= ps.requiredStreak {
			ps.activeIdx = bestIdx
			ps.betterStreak = 0
			ps.bestCandidate = -1
			ps.migrations++
			p := ps.paths[bestIdx]
			return true, PathCandidate{ID: p.ID, Addr: p.Addr}
		}
	} else {
		ps.betterStreak = 0
		ps.bestCandidate = -1
	}
	return false, PathCandidate{}
}

// Snapshot returns a copy of all path metrics for observability / scorecards.
func (ps *PathSelector) Snapshot() []PathMetrics {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	out := make([]PathMetrics, len(ps.paths))
	for i, p := range ps.paths {
		out[i] = *p
	}
	return out
}

// EncodePathProbe builds an authenticated FramePathProbe (0x88) payload.
func (c *Codec) EncodePathProbe(sessionID uint64, probeID uint32, pathID uint8, sendNano int64, now time.Time) ([]byte, error) {
	var body [14]byte
	body[0] = FramePathProbe
	binary.BigEndian.PutUint32(body[1:5], probeID)
	binary.BigEndian.PutUint64(body[5:13], uint64(sendNano))
	body[13] = pathID
	return c.encodeRawPlaintext(nil, DirClientToServer, sessionID, body[:], now)
}

// EncodePathPong answers a FramePathProbe with FramePathPong (0x89), embedding
// the server's receive timestamp so the client can measure one-way queue delay.
func (c *Codec) EncodePathPong(sessionID uint64, probeBody []byte, serverRecvNano int64, now time.Time) ([]byte, error) {
	if len(probeBody) < 14 || probeBody[0] != FramePathProbe {
		return nil, ErrPacketTooShort
	}
	var body [22]byte
	body[0] = FramePathPong
	copy(body[1:13], probeBody[1:13]) // probeID + clientSendNano
	binary.BigEndian.PutUint64(body[13:21], uint64(serverRecvNano))
	body[21] = probeBody[13] // pathID
	return c.encodeRawPlaintext(nil, DirServerToClient, sessionID, body[:], now)
}

// ParsePathPong decodes a FramePathPong body.
func ParsePathPong(body []byte) (probeID uint32, clientSendNano, serverRecvNano int64, pathID uint8, ok bool) {
	if len(body) < 22 || body[0] != FramePathPong {
		return 0, 0, 0, 0, false
	}
	probeID = binary.BigEndian.Uint32(body[1:5])
	clientSendNano = int64(binary.BigEndian.Uint64(body[5:13]))
	serverRecvNano = int64(binary.BigEndian.Uint64(body[13:21]))
	pathID = body[21]
	return probeID, clientSendNano, serverRecvNano, pathID, true
}
