package plainudp

import (
	"testing"
	"time"
)

func TestLossReportSequenceAccounting(t *testing.T) {
	for _, tc := range []struct {
		name        string
		late        []uint64
		lost, burst int
	}{
		{"real burst", nil, 3, 3},
		{"reordered feedback", []uint64{4, 2, 3}, 0, 0},
		{"duplicate and stale packets", []uint64{3, 3, 1, 5}, 2, 1},
		{"partial recovery", []uint64{4}, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewFECReceiver(true)
			now := time.Now()
			r.ObserveSeq(1, now)
			r.ObserveSeq(5, now)
			for _, seq := range tc.late {
				r.ObserveFrame(seq, FrameHARQNack, now)
			}
			for seq := uint64(6); seq <= 15; seq++ {
				r.ObserveSeq(seq, now)
			}
			now = now.Add(time.Second)
			for i, kind := range []byte{FrameLossReport, FrameHARQNack} {
				if r.ObserveFrame(uint64(16+i), kind, now) != nil {
					t.Fatal("feedback elicited feedback")
				}
			}
			n, lost, burst, ok := ParseLossReportFrame(r.ObserveSeq(18, now))
			if !ok || n != 18 || lost != tc.lost || burst != tc.burst {
				t.Fatalf("observed=%d lost=%d burst=%d", n, lost, burst)
			}
			if r.ObserveSeq(19, now) != nil {
				t.Fatal("reported twice in one window")
			}
		})
	}
}

func TestLossReportWindowIsBounded(t *testing.T) {
	r := NewFECReceiver(true)
	now := time.Now()
	for seq := uint64(1); seq <= 257; seq += 2 {
		r.ObserveSeq(seq, now)
	}
	if len(r.gaps) > maxOpenGaps {
		t.Fatal("unbounded reorder tracking")
	}
	n, lost, burst, ok := ParseLossReportFrame(r.ObserveSeq(258, now.Add(time.Second)))
	if !ok || n != 258 || lost != 128 || burst != 1 {
		t.Fatalf("observed=%d lost=%d burst=%d", n, lost, burst)
	}
	r.ObserveSeq(260, now.Add(time.Second))
	r.ObserveSeq(258, now.Add(time.Second))
	for seq := uint64(261); seq < 274; seq++ {
		r.ObserveSeq(seq, now.Add(time.Second))
	}
	n, lost, burst, ok = ParseLossReportFrame(r.ObserveSeq(274, now.Add(2*time.Second)))
	if !ok || n != 16 || lost != 1 || burst != 1 {
		t.Fatalf("stale packet changed subsequent report: %d/%d burst=%d", lost, n, burst)
	}
}
