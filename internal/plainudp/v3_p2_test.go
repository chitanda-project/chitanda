package plainudp

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestGF256FECAndHARQRecovery(t *testing.T) {
	const k = 10
	sources := make([][]byte, k)
	for i := 0; i < k; i++ {
		// Deliberately variable-length packets (37B .. 900B).
		sources[i] = bytes.Repeat([]byte{byte(i + 1)}, 37+i*91)
	}

	// Generate 3 initial FEC repairs + 2 on-demand HARQ extra repairs.
	initialRepairs, err := EncodeFECBlock(100, sources, 0, 3)
	if err != nil {
		t.Fatalf("EncodeFECBlock initial: %v", err)
	}
	harqRepairs, err := EncodeFECBlock(100, sources, 3, 2)
	if err != nil {
		t.Fatalf("EncodeFECBlock HARQ: %v", err)
	}

	// Simulate 4 lost source packets (indices 1, 4, 7, 9 -> 40% burst loss!).
	// Initial 3 repairs leave us 1 short; HARQ delivers 1 extra repair -> 100% recovery!
	dec := NewFECGenerationDecoder(100, k, time.Now())
	lost := map[int]bool{1: true, 4: true, 7: true, 9: true}
	for i := 0; i < k; i++ {
		if lost[i] {
			continue
		}
		_, done, err := dec.AddSymbol(FECSymbol{GenID: 100, Index: uint8(i), K: k, Data: sources[i]})
		if err != nil || done {
			t.Fatalf("unexpected early done/err on source %d: done=%v err=%v", i, done, err)
		}
	}
	for _, r := range initialRepairs {
		_, done, err := dec.AddSymbol(r)
		if err != nil || done {
			t.Fatalf("unexpected done/err with 9/10 symbols: done=%v err=%v", done, err)
		}
	}
	if missing := dec.MissingCount(); missing != 1 {
		t.Fatalf("MissingCount = %d, want 1 (triggers HARQ NACK for 1 extra repair)", missing)
	}

	// Deliver 1 on-demand HARQ repair symbol -> full decode!
	recovered, done, err := dec.AddSymbol(harqRepairs[0])
	if err != nil || !done {
		t.Fatalf("HARQ decode failed: done=%v err=%v", done, err)
	}
	if len(recovered) != len(lost) {
		t.Fatalf("recovered %d packets, want %d", len(recovered), len(lost))
	}
	for idx := range lost {
		if !bytes.Equal(recovered[idx], sources[idx]) {
			t.Fatalf("recovered source[%d] mismatch (got %dB want %dB)", idx, len(recovered[idx]), len(sources[idx]))
		}
	}
}

func TestIntelligentAutoFECZeroWasteAndAutoRecovery(t *testing.T) {
	ctrl := NewAutoFECController(AutoFECConfig{
		Mode:         FECModeAuto,
		GenK:         12,
		RecoveryHold: 5 * time.Second,
		EnableHARQ:   true,
	})
	now := time.Unix(1_700_000_000, 0)

	// 1. Clean fiber link (0% loss): must stay CALM with 0 repairs & HARQ off (0% traffic amplification!).
	dec := ctrl.Update(LinkTelemetry{ObservedPackets: 200, LostPackets: 0, Now: now})
	if dec.State != FECStateCalm || dec.Repairs != 0 || dec.HARQEnabled {
		t.Fatalf("clean link should have 0 repairs, got %+v", dec)
	}

	// 2. Weak link suddenly hits 8% loss + burst of 2 -> must automatically engage FEC + HARQ!
	now = now.Add(time.Second)
	dec = ctrl.Update(LinkTelemetry{ObservedPackets: 100, LostPackets: 8, MaxBurstLoss: 2, Now: now})
	if dec.State != FECStateActive || dec.Repairs < 2 || !dec.HARQEnabled {
		t.Fatalf("degraded link should activate adaptive FEC+HARQ, got %+v", dec)
	}
	t.Logf("Degraded (8%% loss, burst=2): state=%s repairs=%d/%d HARQ=%v upper=%.1f%%", dec.State, dec.Repairs, 12, dec.HARQEnabled, dec.LossUpper*100)

	// 3. Link recovers to 0% loss -> decays smoothly back to CALM (0 repairs)!
	for i := 0; i < 20; i++ {
		now = now.Add(3 * time.Second)
		dec = ctrl.Update(LinkTelemetry{ObservedPackets: 200, LostPackets: 0, Now: now})
	}
	if dec.State != FECStateCalm || dec.Repairs != 0 {
		t.Fatalf("expected auto-FEC to decay back to CALM (0 repairs) after recovery, got %+v", dec)
	}
}

func TestReorderBufferReordersAndReleasesOnTimeout(t *testing.T) {
	rb := NewReorderBuffer(30*time.Millisecond, 64)
	now := time.Unix(1_700_000_000, 0)

	// Seq 1 arrives in order.
	out := rb.Push(1, []byte("p1"), now)
	if len(out) != 1 || string(out[0]) != "p1" {
		t.Fatalf("seq 1 mismatch: %v", out)
	}
	// Seq 3 arrives before seq 2 (out of order -> buffered).
	out = rb.Push(3, []byte("p3"), now.Add(5*time.Millisecond))
	if len(out) != 0 {
		t.Fatalf("seq 3 should wait for seq 2, got %v", out)
	}
	// Seq 2 arrives (reconstructed by FEC) -> delivers 2 then 3 in order!
	out = rb.Push(2, []byte("p2"), now.Add(10*time.Millisecond))
	if len(out) != 2 || string(out[0]) != "p2" || string(out[1]) != "p3" {
		t.Fatalf("reordered delivery mismatch: %q", out)
	}
	// Seq 5 arrives with seq 4 permanently lost -> released after 30ms hold.
	_ = rb.Push(5, []byte("p5"), now.Add(15*time.Millisecond))
	out = rb.FlushExpired(now.Add(50 * time.Millisecond))
	if len(out) != 1 || string(out[0]) != "p5" {
		t.Fatalf("expected expired gap release of p5, got %v", out)
	}
}

func TestMultiPortOneWayScoringAndSeamlessMigration(t *testing.T) {
	psk := []byte("chitanda-multipath-psk-0123456789abcdef")
	codec, err := NewCodec(psk, "edge-1")
	if err != nil {
		t.Fatal(err)
	}

	// Verify PathProbe <-> PathPong wire round-trip.
	now := time.Now()
	probePkt, err := codec.EncodePathProbe(9001, 1, 2, now.UnixNano(), now)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := codec.DecodeRawFrame(probePkt, DirClientToServer, now)
	if err != nil || fr.FrameType != FramePathProbe {
		t.Fatalf("decode PathProbe failed: %+v %v", fr, err)
	}
	pongPkt, err := codec.EncodePathPong(fr.SessionID, fr.Body, now.Add(25*time.Millisecond).UnixNano(), now)
	if err != nil {
		t.Fatal(err)
	}
	pfr, err := codec.DecodeRawFrame(pongPkt, DirServerToClient, now)
	if err != nil || pfr.FrameType != FramePathPong {
		t.Fatalf("decode PathPong failed: %+v %v", pfr, err)
	}
	pid, cSend, sRecv, pathID, ok := ParsePathPong(pfr.Body)
	if !ok || pid != 1 || pathID != 2 || sRecv <= cSend {
		t.Fatalf("ParsePathPong mismatch: ok=%v pid=%d pathID=%d", ok, pid, pathID)
	}

	// Multi-port migration test: 3 ports (40000, 40001, 40002).
	// Port 40000 starts active, then suffers 80ms one-way queue bloat + 15% loss while 40002 stays crisp (20ms, 0% loss).
	ps := NewPathSelector([]PathCandidate{
		{ID: 0, Addr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40000}},
		{ID: 1, Addr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40001}},
		{ID: 2, Addr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40002}},
	})
	base := time.Unix(1_700_000_000, 0)
	// Simulate arbitrary +5s clock offset between client and server to prove clock-skew invariance!
	const clockOffsetNs = int64(5 * time.Second)

	// Seed baseline probes on all 3 ports: port 0 & 2 crisp (20ms), port 1 slower (45ms).
	rtts := [3]int64{20_000_000, 45_000_000, 20_000_000}
	for id := uint8(0); id < 3; id++ {
		ps.RecordProbeSent(id)
		sendNs := base.UnixNano()
		ps.RecordProbePong(id, sendNs, sendNs+clockOffsetNs+rtts[id]/2, sendNs+rtts[id], base)
	}

	// Degrade port 0 with +80ms one-way queue delay and packet loss while port 2 stays clean.
	migrated := false
	var chosen PathCandidate
	for step := 1; step <= 4; step++ {
		ts := base.Add(time.Duration(step) * 500 * time.Millisecond)
		ps.RecordProbeSent(0)
		if m, cand := ps.RecordProbeLoss(0, ts); m {
			migrated = true
			chosen = cand
		}
		ps.RecordProbeSent(0)
		if m, cand := ps.RecordProbePong(0, ts.UnixNano(), ts.UnixNano()+clockOffsetNs+90_000_000, ts.UnixNano()+100_000_000, ts); m {
			migrated = true
			chosen = cand
		}

		ps.RecordProbeSent(2)
		if m, cand := ps.RecordProbePong(2, ts.UnixNano(), ts.UnixNano()+clockOffsetNs+10_000_000, ts.UnixNano()+20_000_000, ts); m {
			migrated = true
			chosen = cand
		}
	}
	if !migrated || chosen.ID != 2 || chosen.Addr.Port != 40002 {
		t.Fatalf("expected seamless migration to port 40002, migrated=%v chosen=%+v snap=%+v", migrated, chosen, ps.Snapshot())
	}
	active, ok := ps.Active()
	if !ok || active.Addr.Port != 40002 || ps.Migrations() == 0 {
		t.Fatalf("active path after migration = %+v (migrations=%d)", active, ps.Migrations())
	}
	t.Logf("Seamlessly migrated session from :40000 -> :%d (migrations=%d, scores=%s)",
		active.Addr.Port, ps.Migrations(), formatScores(ps.Snapshot()))
}

func formatScores(ms []PathMetrics) string {
	var b bytes.Buffer
	for i, m := range ms {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, ":%d=%.1f(loss=%.0f%%,owd=%.1fms)", m.Addr.Port, m.Score, m.LossRate*100, m.EWMAOneWayMs)
	}
	return b.String()
}
