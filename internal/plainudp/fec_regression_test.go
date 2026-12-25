package plainudp

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestFECShortGroupOutOfOrderDelivery(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	makeShortBurst := func(t *testing.T) (dataFrames [][]byte, repairFrames [][]byte, expected [][]byte) {
		t.Helper()
		ctrl := NewAutoFECController(AutoFECConfig{
			Mode:       FECModeOn,
			GenK:       12,
			EnableHARQ: true,
		})
		sender := NewFECSender(ctrl)
		sender.OnLossReport(40, 4, 2, now)
		if sender.CurrentRepairs() < 2 {
			t.Fatalf("expected >= 2 repairs active, got %d", sender.CurrentRepairs())
		}
		for i := 0; i < 6; i++ {
			body, err := EncodeInnerBody("1.1.1.1:443", []byte(fmt.Sprintf("game-pkt-%02d", i)))
			if err != nil {
				t.Fatal(err)
			}
			df, rfs, used := sender.WrapData(body, now)
			if !used || len(rfs) != 0 {
				t.Fatalf("pkt %d: used=%v rfs=%d", i, used, len(rfs))
			}
			expected = append(expected, body)
			dataFrames = append(dataFrames, df)
		}
		repairFrames = sender.FlushIdle(now.Add(15*time.Millisecond), 12*time.Millisecond)
		if len(repairFrames) < 2 {
			t.Fatalf("expected >= 2 tail-flushed repairs, got %d", len(repairFrames))
		}
		return dataFrames, repairFrames, expected
	}

	type wireFrame struct {
		raw      []byte
		isRepair bool
	}

	verifyOrder := func(t *testing.T, name string, seq []wireFrame, expected [][]byte) {
		t.Helper()
		recv := NewFECReceiver(true)
		got := make(map[string]int)
		for step, wf := range seq {
			sym, err := ParseFECFrame(wf.raw)
			if err != nil {
				t.Fatalf("%s step %d ParseFECFrame: %v", name, step, err)
			}
			deliveries, err := recv.PushSymbol(sym, wf.isRepair, now.Add(time.Duration(step)*time.Millisecond))
			if err != nil {
				t.Fatalf("%s step %d PushSymbol failed: %v", name, step, err)
			}
			for _, d := range deliveries {
				got[string(d)]++
			}
		}
		if len(got) != len(expected) {
			t.Fatalf("%s: delivered %d/%d unique packets", name, len(got), len(expected))
		}
		for i, want := range expected {
			if c := got[string(want)]; c != 1 {
				t.Fatalf("%s: packet %d delivered %d times (want 1)", name, i, c)
			}
		}
		if nacks := recv.PendingHARQNacks(now.Add(50 * time.Millisecond)); len(nacks) != 0 {
			t.Fatalf("%s: expected 0 HARQ NACKs after full delivery, got %d", name, len(nacks))
		}
	}

	dfs, rfs, expected := makeShortBurst(t)

	// 1. Both repair packets arrive before all 6 source packets.
	t.Run("repairs_before_all_sources", func(t *testing.T) {
		var seq []wireFrame
		seq = append(seq, wireFrame{rfs[0], true}, wireFrame{rfs[1], true})
		for _, df := range dfs {
			seq = append(seq, wireFrame{df, false})
		}
		verifyOrder(t, "repairs_before_all_sources", seq, expected)
	})

	// 2. First repair arrives before all 6 sources, second repair arrives last.
	t.Run("one_repair_first_then_all_sources", func(t *testing.T) {
		var seq []wireFrame
		seq = append(seq, wireFrame{rfs[0], true})
		for _, df := range dfs {
			seq = append(seq, wireFrame{df, false})
		}
		seq = append(seq, wireFrame{rfs[1], true})
		verifyOrder(t, "one_repair_first_then_all_sources", seq, expected)
	})

	// 3. Source 0 arrives, then Repair 0 shrinks K to 6, then Sources 1..5 arrive (previously dropped 5/6!).
	t.Run("source0_then_repair0_then_remaining_sources", func(t *testing.T) {
		var seq []wireFrame
		seq = append(seq, wireFrame{dfs[0], false}, wireFrame{rfs[0], true})
		for i := 1; i < len(dfs); i++ {
			seq = append(seq, wireFrame{dfs[i], false})
		}
		verifyOrder(t, "source0_then_repair0_then_remaining_sources", seq, expected)
	})

	// 4. Repair arrives first AND 2 source packets are dropped -> GF(256) recovers all 6/6!
	t.Run("repair_first_with_two_dropped_sources", func(t *testing.T) {
		var seq []wireFrame
		seq = append(seq, wireFrame{rfs[0], true}, wireFrame{dfs[0], false}, wireFrame{dfs[1], false},
			wireFrame{rfs[1], true}, wireFrame{dfs[3], false}, wireFrame{dfs[4], false})
		verifyOrder(t, "repair_first_with_two_dropped_sources", seq, expected)
	})

	// 5. All 6 sources arrive in order, then tail-flushed repair arrives -> completes cleanly with 0 NACKs.
	t.Run("all_sources_then_repair", func(t *testing.T) {
		var seq []wireFrame
		for _, df := range dfs {
			seq = append(seq, wireFrame{df, false})
		}
		seq = append(seq, wireFrame{rfs[0], true})
		verifyOrder(t, "all_sources_then_repair", seq, expected)
	})

	// 6. Conflicting K values must still be rejected.
	t.Run("reject_invalid_k_and_index", func(t *testing.T) {
		recv := NewFECReceiver(true)
		symR, err := ParseFECFrame(rfs[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := recv.PushSymbol(symR, true, now); err != nil {
			t.Fatalf("first repair failed: %v", err)
		}
		// Second repair claiming K=5 contradicts finalized K=6.
		badRepair := FECSymbol{GenID: symR.GenID, Index: 5, K: 5, Data: bytes.Repeat([]byte{1}, len(symR.Data))}
		if _, err := recv.PushSymbol(badRepair, true, now); err == nil {
			t.Fatal("expected error for second repair with conflicting K")
		}
		// Source claiming index 6 (>= actual K=6) must be rejected.
		badSource := FECSymbol{GenID: symR.GenID, Index: 6, K: 12, Data: []byte("bad")}
		if _, err := recv.PushSymbol(badSource, false, now); err == nil {
			t.Fatal("expected error for source index >= finalized K")
		}
	})
}

func TestHARQAdaptiveCacheSurvivesHighRateAnd100msRTT(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	ctrl := NewAutoFECController(AutoFECConfig{
		Mode:       FECModeOn,
		GenK:       12,
		EnableHARQ: true,
	})
	sender := NewFECSender(ctrl)
	sender.OnLossReport(100, 8, 2, base)
	sender.SetRTT(105 * time.Millisecond)

	// Simulate ~100 Mbps: 100 generations x 12 x 1200B = 1.44 MB over ~120ms.
	payload := bytes.Repeat([]byte("A"), 1200)
	for g := 0; g < 100; g++ {
		ts := base.Add(time.Duration(g) * 1200 * time.Microsecond)
		for i := 0; i < 12; i++ {
			_, _, used := sender.WrapData(payload, ts)
			if !used {
				t.Fatalf("gen %d pkt %d: expected active FEC", g+1, i)
			}
		}
	}

	// After 100 generations (~120ms elapsed, > 105ms RTT), generation 1 MUST still
	// be retained in the sender ring and answer a HARQ NACK!
	nackTime := base.Add(140 * time.Millisecond)
	extras := sender.HandleHARQNack(1, 2, nackTime)
	if len(extras) != 2 {
		t.Fatalf("expected 2 HARQ repairs for gen 1 after 100 generations/140ms, got %d", len(extras))
	}

	// Verify memory cap stays strictly bounded under sustained flood (1000 gens ~ 16.8 MB raw).
	for g := 0; g < 1000; g++ {
		ts := nackTime.Add(time.Duration(g) * 200 * time.Microsecond)
		for i := 0; i < 12; i++ {
			sender.WrapData(payload, ts)
		}
	}
	sender.mu.Lock()
	ringBytes := sender.ringBytes
	maxBytes := sender.maxBytes
	sender.mu.Unlock()
	if ringBytes > maxBytes {
		t.Fatalf("sender ringBytes=%d exceeded maxBytes=%d", ringBytes, maxBytes)
	}
}

func TestFECReceiverRTTAwareHARQRetrySpacing(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	recv := NewFECReceiver(true)
	recv.SetRTT(100 * time.Millisecond)

	// Push 10 of 12 source symbols so generation 1 is incomplete.
	for i := 0; i < 10; i++ {
		_, err := recv.PushSymbol(FECSymbol{
			GenID: 1,
			Index: uint8(i),
			K:     12,
			Data:  []byte(fmt.Sprintf("p-%d", i)),
		}, false, base)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Round 1 NACK fires after harqWait (~25ms at 100ms RTT).
	n1 := recv.PendingHARQNacks(base.Add(30 * time.Millisecond))
	if len(n1) != 1 {
		t.Fatalf("expected round-1 NACK at 30ms, got %d", len(n1))
	}
	// At +40ms after round 1 (70ms total), round 2 MUST NOT fire prematurely
	// because round 1 repairs need ~100ms RTT to arrive!
	if nEarly := recv.PendingHARQNacks(base.Add(70 * time.Millisecond)); len(nEarly) != 0 {
		t.Fatalf("round-2 NACK fired prematurely at 70ms (RTT=100ms): got %d", len(nEarly))
	}
	// After RTT + margin (~115ms after round 1 -> 150ms total), round 2 fires.
	if n2 := recv.PendingHARQNacks(base.Add(150 * time.Millisecond)); len(n2) != 1 {
		t.Fatalf("expected round-2 NACK at 150ms, got %d", len(n2))
	}
}
