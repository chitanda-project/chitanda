package bbr

import (
	"math/rand/v2"
	"testing"
	"time"
)

type inflightPkt struct {
	pn      uint64
	ackTime time.Time
	rtt     time.Duration
	lost    bool
}

// simulateBBR runs a pipelined bottleneck-link simulator with pacing, queue delay,
// tail-drop buffer, and independent random packet loss.
func simulateBBR(t *testing.T, bandwidthBps float64, baseRTT time.Duration, lossRate float64, simDuration time.Duration) (goodputRatio float64, finalMode Mode) {
	t.Helper()
	const mtu = 1280
	ctrl := New(mtu)
	rng := rand.New(rand.NewPCG(42, 1337))

	start := time.Unix(1_700_000_000, 0)
	end := start.Add(simDuration)
	now := start
	nextSend := start
	linkFreeAt := start
	maxQueueDelay := baseRTT // 1x BDP bottleneck buffer
	pktServiceTime := time.Duration(float64(mtu) / bandwidthBps * float64(time.Second))

	var pktNum uint64
	var inFlight uint64
	var totalAcked uint64
	var queue []inflightPkt

	for now.Before(end) {
		// Determine next event: earliest ACK arrival or next paced send.
		canSendNow := ctrl.CanSend(inFlight)
		hasAck := len(queue) > 0
		if !canSendNow && !hasAck {
			break
		}

		if hasAck {
			// Pop the earliest event by ackTime (UDP/QUIC packets don't HOL-block on lost packets).
			bestIdx := 0
			for i := 1; i < len(queue); i++ {
				if queue[i].ackTime.Before(queue[bestIdx].ackTime) {
					bestIdx = i
				}
			}
			if !canSendNow || !nextSend.Before(queue[bestIdx].ackTime) {
				ev := queue[bestIdx]
				queue[bestIdx] = queue[len(queue)-1]
				queue = queue[:len(queue)-1]
				now = ev.ackTime
				prior := inFlight
				if inFlight >= mtu {
					inFlight -= mtu
				}
				if ev.lost {
					ctrl.OnCongestionEvent(ev.pn, mtu, prior)
				} else {
					ctrl.OnPacketAcked(now, ev.pn, mtu, prior, ev.rtt)
					totalAcked += mtu
				}
				if nextSend.Before(now) {
					nextSend = now
				}
				continue
			}
		}

		// Send one packet at nextSend.
		if nextSend.After(now) {
			now = nextSend
		}
		pktNum++
		ctrl.OnPacketSent(now, inFlight, pktNum, mtu, true)
		inFlight += mtu

		// Enqueue at bottleneck link.
		if linkFreeAt.Before(now) {
			linkFreeAt = now
		}
		qDelay := linkFreeAt.Sub(now)
		lost := qDelay > maxQueueDelay || rng.Float64() < lossRate
		if !lost {
			linkFreeAt = linkFreeAt.Add(pktServiceTime)
		}
		pktRTT := baseRTT + qDelay + pktServiceTime
		ackTime := now.Add(pktRTT)
		if lost {
			ackTime = now.Add(baseRTT + maxQueueDelay)
		}
		queue = append(queue, inflightPkt{pn: pktNum, ackTime: ackTime, rtt: pktRTT, lost: lost})

		rate := ctrl.PacingRate(baseRTT)
		spacing := time.Duration(float64(mtu) / rate * float64(time.Second))
		if spacing < time.Microsecond {
			spacing = time.Microsecond
		}
		nextSend = now.Add(spacing)
	}

	elapsed := end.Sub(start).Seconds()
	goodput := float64(totalAcked) / elapsed
	return goodput / bandwidthBps, ctrl.Mode()
}

func TestBBRStartupDrainProbeBW(t *testing.T) {
	// 50 Mbps link, 40ms RTT, 0% loss over 4 seconds (100 RTTs)
	ratio, mode := simulateBBR(t, 50*1000*1000/8.0, 40*time.Millisecond, 0.0, 4*time.Second)
	t.Logf("0%% loss: goodput=%.1f%% of bottleneck, mode=%s", ratio*100, mode)
	if mode != ModeProbeBW && mode != ModeDrain {
		t.Fatalf("expected BBR to exit Startup into Drain/ProbeBW, got %s", mode)
	}
	if ratio < 0.85 {
		t.Fatalf("clean-link BBR goodput ratio too low: %.2f", ratio)
	}
}

func TestBBRResistsRandomPacketLoss(t *testing.T) {
	// 50 Mbps link, 60ms RTT under 5% and 10% random packet loss over 5 seconds.
	// Classic Cubic collapses to <15% at 5% loss and <5% at 10% loss; BBR holds near wire rate!
	for _, tc := range []struct {
		loss     float64
		minRatio float64
	}{
		{0.05, 0.78},
		{0.10, 0.70},
	} {
		ratio, mode := simulateBBR(t, 50*1000*1000/8.0, 60*time.Millisecond, tc.loss, 5*time.Second)
		t.Logf("%.0f%% random loss: goodput=%.1f%% of bottleneck, mode=%s", tc.loss*100, ratio*100, mode)
		if ratio < tc.minRatio {
			t.Fatalf("at %.0f%% random loss, BBR goodput ratio = %.2f, want >= %.2f", tc.loss*100, ratio, tc.minRatio)
		}
	}
}

func TestBBRProbeRTTTriggersAfterWindow(t *testing.T) {
	ctrl := New(1280)
	now := time.Unix(1_700_000_000, 0)
	for i := uint64(1); i <= 40; i++ {
		ctrl.OnPacketSent(now, i*1280, i, 1280, true)
		now = now.Add(time.Millisecond)
		ctrl.OnPacketAcked(now.Add(30*time.Millisecond), i, 1280, i*1280, 30*time.Millisecond)
	}
	if ctrl.MinRTT() != 30*time.Millisecond {
		t.Fatalf("MinRTT = %v, want 30ms", ctrl.MinRTT())
	}
	now = now.Add(11 * time.Second)
	ctrl.OnPacketSent(now, 10*1280, 41, 1280, true)
	ctrl.OnPacketAcked(now.Add(55*time.Millisecond), 41, 1280, 10*1280, 55*time.Millisecond)
	if ctrl.Mode() != ModeProbeRTT {
		t.Fatalf("expected ModeProbeRTT after 10s RTT expiry, got %s", ctrl.Mode())
	}
	if ctrl.CongestionWindow() != 4*1280 {
		t.Fatalf("ProbeRTT CWND = %d, want %d", ctrl.CongestionWindow(), 4*1280)
	}
}
