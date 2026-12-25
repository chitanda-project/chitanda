package plainudp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync/atomic"
	"time"
)

// CalibResult is the discovered path PMTU and middlebox drop window.
type CalibResult struct {
	MaxWire      int
	Window       DropWindow
	DiscoveredAt time.Time
}

// CalibSettings tunes the runtime binary-search prober.
type CalibSettings struct {
	MinWire       int           // Smallest probe wire size (default 128)
	MaxWireCap    int           // Upper bound for PMTU search (default 1472)
	OuterOverhead int           // Extra outer wrapper bytes (e.g. QUIC Look short header)
	Retries       int           // Attempts per probe size to resist random loss (default 3)
	Timeout       time.Duration // Wait per probe attempt (default 250ms)
	ScanStep      int           // Stride for initial drop-window sweep (default 64)
}

func (s CalibSettings) withDefaults() CalibSettings {
	if s.MinWire <= 0 {
		s.MinWire = 128
	}
	if s.MaxWireCap <= 0 {
		s.MaxWireCap = 1472
	}
	if s.Retries <= 0 {
		s.Retries = 3
	}
	if s.Timeout <= 0 {
		s.Timeout = 250 * time.Millisecond
	}
	if s.ScanStep <= 0 {
		s.ScanStep = 64
	}
	return s
}

// CalibProbeFunc sends a single calibration probe padded to wireLen bytes and
// waits up to timeout for the server's FrameCalibReply of the same wireLen.
// Returns true if the round-trip succeeded, false if dropped/timed out.
type CalibProbeFunc func(ctx context.Context, probeID uint32, wireLen int) (bool, error)

var calibProbeSeq atomic.Uint32

// EncodeCalibProbe builds an authenticated FrameCalibProbe padded to exact wireLen.
func (c *Codec) EncodeCalibProbe(sessionID uint64, probeID uint32, wireLen, outerOverhead int, now time.Time) ([]byte, error) {
	minBody := 7 // [0x83][4B probeID][2B desiredReplyWireLen]
	minWire := outerOverhead + baseAEADWireOverhead + minBody
	if wireLen < minWire {
		wireLen = minWire
	}
	padLen := wireLen - minWire
	body := make([]byte, minBody+padLen)
	body[0] = FrameCalibProbe
	binary.BigEndian.PutUint32(body[1:5], probeID)
	binary.BigEndian.PutUint16(body[5:7], uint16(wireLen))
	if padLen > 0 {
		_, _ = rand.Read(body[minBody:])
	}
	return c.encodeRawPlaintext(nil, DirClientToServer, sessionID, body, now)
}

// EncodeCalibReply answers a FrameCalibProbe with an authenticated FrameCalibReply
// padded to the requested wireLen (capped at 1500 to prevent amplification).
func (c *Codec) EncodeCalibReply(sessionID uint64, probeBody []byte, outerOverhead int, now time.Time) ([]byte, error) {
	if len(probeBody) < 7 || probeBody[0] != FrameCalibProbe {
		return nil, ErrPacketTooShort
	}
	probeID := binary.BigEndian.Uint32(probeBody[1:5])
	desiredWire := int(binary.BigEndian.Uint16(probeBody[5:7]))
	// Anti-amplification cap: reply is never larger than the probe itself (and <= 1500).
	maxAllowed := outerOverhead + baseAEADWireOverhead + len(probeBody)
	if desiredWire > maxAllowed {
		desiredWire = maxAllowed
	}
	if desiredWire > 1500 {
		desiredWire = 1500
	}
	minBody := 5 // [0x84][4B probeID]
	minWire := outerOverhead + baseAEADWireOverhead + minBody
	if desiredWire < minWire {
		desiredWire = minWire
	}
	padLen := desiredWire - minWire
	body := make([]byte, minBody+padLen)
	body[0] = FrameCalibReply
	binary.BigEndian.PutUint32(body[1:5], probeID)
	if padLen > 0 {
		_, _ = rand.Read(body[minBody:])
	}
	return c.encodeRawPlaintext(nil, DirServerToClient, sessionID, body, now)
}

// ParseCalibReply extracts probeID from a FrameCalibReply body.
func ParseCalibReply(body []byte) (uint32, bool) {
	if len(body) < 5 || body[0] != FrameCalibReply {
		return 0, false
	}
	return binary.BigEndian.Uint32(body[1:5]), true
}

// RunCalibration performs runtime PMTU binary search + drop-window scan & edge
// localization in ~15-25 RTTs, resisting random loss via per-size retry quorum.
func RunCalibration(ctx context.Context, settings CalibSettings, probe CalibProbeFunc) (CalibResult, error) {
	cfg := settings.withDefaults()
	minWire := max(cfg.MinWire, cfg.OuterOverhead+baseAEADWireOverhead+7)

	testSize := func(wireLen int) (bool, error) {
		for attempt := 0; attempt < cfg.Retries; attempt++ {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			pctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
			ok, err := probe(pctx, calibProbeSeq.Add(1), wireLen)
			cancel()
			if err != nil && ctx.Err() != nil {
				return false, ctx.Err()
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	}

	// Verify baseline minimum packet passes.
	baseOK, err := testSize(minWire)
	if err != nil {
		return CalibResult{}, err
	}
	if !baseOK {
		return CalibResult{}, fmt.Errorf("plainudp calib: baseline probe (%dB) failed", minWire)
	}

	// Phase 1: PMTU binary search in [1200 .. MaxWireCap].
	pmtuLo := min(1200, cfg.MaxWireCap)
	if pmtuLo < minWire {
		pmtuLo = minWire
	}
	pmtuHi := cfg.MaxWireCap
	bestPMTU := minWire
	if ok, err := testSize(pmtuHi); err != nil {
		return CalibResult{}, err
	} else if ok {
		bestPMTU = pmtuHi
	} else {
		lo, hi := minWire, pmtuHi
		if ok1200, err := testSize(pmtuLo); err != nil {
			return CalibResult{}, err
		} else if ok1200 {
			lo = pmtuLo
			bestPMTU = pmtuLo
		}
		for hi-lo > 8 {
			mid := (lo + hi) / 2
			ok, err := testSize(mid)
			if err != nil {
				return CalibResult{}, err
			}
			if ok {
				lo = mid
				bestPMTU = mid
			} else {
				hi = mid - 1
			}
		}
	}

	// Phase 2: Drop-window sweep across [minWire .. bestPMTU].
	// Check canonical qbreak center (420B) first, then stride scan.
	droppedPoint := -1
	if 420 > minWire && 420 < bestPMTU {
		ok, err := testSize(420)
		if err != nil {
			return CalibResult{}, err
		}
		if !ok {
			droppedPoint = 420
		}
	}
	if droppedPoint < 0 {
		for s := minWire + cfg.ScanStep; s < bestPMTU; s += cfg.ScanStep {
			ok, err := testSize(s)
			if err != nil {
				return CalibResult{}, err
			}
			if !ok {
				droppedPoint = s
				break
			}
		}
	}

	var win DropWindow
	if droppedPoint > 0 {
		// Binary-search lower edge in [minWire .. droppedPoint].
		loPass, loDrop := minWire, droppedPoint
		for loDrop-loPass > 4 {
			mid := (loPass + loDrop) / 2
			ok, err := testSize(mid)
			if err != nil {
				return CalibResult{}, err
			}
			if ok {
				loPass = mid
			} else {
				loDrop = mid
			}
		}
		// Binary-search upper edge in [droppedPoint .. bestPMTU].
		hiDrop, hiPass := droppedPoint, bestPMTU
		for hiPass-hiDrop > 4 {
			mid := (hiDrop + hiPass) / 2
			ok, err := testSize(mid)
			if err != nil {
				return CalibResult{}, err
			}
			if ok {
				hiPass = mid
			} else {
				hiDrop = mid
			}
		}
		// Pad edges slightly conservatively by 4B so boundary packets never graze the filter.
		win = DropWindow{
			Lo: max(minWire, loPass+1),
			Hi: min(bestPMTU-1, hiPass-1),
		}
	}

	return CalibResult{
		MaxWire:      bestPMTU,
		Window:       win,
		DiscoveredAt: time.Now(),
	}, nil
}
