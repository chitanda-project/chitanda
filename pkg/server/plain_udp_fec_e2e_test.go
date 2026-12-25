package server

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
)

func TestPlainUDPEndToEndAutoFECAndHARQRecovery(t *testing.T) {
	psk := bytes.Repeat([]byte("fec-harq-e2e-psk-0123456789abcde"), 1)
	serverID := "fec-node"
	now := time.Now()

	// Dual-stack server with default auto-FEC + HARQ + AES-256-GCM.
	srv, err := NewPlainUDPCodecWithOptions(psk, serverID, PlainUDPV3Options{
		FECMode:   "auto",
		HARQ:      true,
		Calibrate: true,
		Cipher:    "aes-256-gcm",
	})
	if err != nil {
		t.Fatalf("NewPlainUDPCodecWithOptions: %v", err)
	}

	cliCodec, err := plainudp.NewCodecAES256GCM(psk, serverID)
	if err != nil {
		t.Fatalf("NewCodecAES256GCM: %v", err)
	}
	ctrl := plainudp.NewAutoFECController(plainudp.AutoFECConfig{
		Mode:       plainudp.FECModeAuto,
		EnableHARQ: true,
	})
	cliSend := plainudp.NewFECSender(ctrl)
	cliRecv := plainudp.NewFECReceiver(true)
	const sid = uint64(9001)

	// 1. Clean link (CALM): WrapData MUST return usedFEC=false (zero bandwidth overhead!).
	inner, err := plainudp.EncodeInnerBody("1.1.1.1:53", []byte("calm-pkt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, used := cliSend.WrapData(inner, now); used {
		t.Fatal("expected zero-overhead CALM path when no loss has been observed")
	}

	// 2. Wake the session on server via a LossReport showing 10% loss + burst 2.
	rep := plainudp.EncodeLossReportFrame(40, 4, 2)
	repWire, err := cliCodec.EncodeFrame(plainudp.DirClientToServer, sid, rep, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, handled, _, _, _, _, _, err := srv.HandleClientWireV3(repWire, now); err != nil || !handled {
		t.Fatalf("server loss report failed: err=%v handled=%v", err, handled)
	}
	// Also activate client sender from identical telemetry.
	cliSend.OnLossReport(40, 4, 2, now)
	if cliSend.CurrentRepairs() < 2 {
		t.Fatalf("expected active FEC repairs >= 2, got %d", cliSend.CurrentRepairs())
	}

	// 3. Send 12 source packets (genK=12), deliberately DROP 2 source packets AND
	//    1 initial repair packet so recovery requires BOTH initial FEC AND a
	//    bounded HARQ NACK round from the server!
	delivered := make(map[string]bool)
	var allRepairs [][]byte
	for i := 0; i < 12; i++ {
		msg := fmt.Sprintf("pkt-%02d", i)
		in, err := plainudp.EncodeInnerBody("8.8.8.8:53", []byte(msg))
		if err != nil {
			t.Fatal(err)
		}
		df, rfs, used := cliSend.WrapData(in, now)
		if !used {
			t.Fatalf("expected FEC active for packet %d", i)
		}
		allRepairs = append(allRepairs, rfs...)
		if i == 2 || i == 7 {
			continue // simulate dropped source packets
		}
		wire, err := cliCodec.EncodeFrame(plainudp.DirClientToServer, sid, df, now)
		if err != nil {
			t.Fatal(err)
		}
		_, h, _, _, p, _, _, err := srv.HandleClientWireV3(wire, now)
		if err != nil {
			t.Fatalf("server rejected source %d: %v", i, err)
		}
		if !h {
			delivered[string(p)] = true
		}
		_, recs := srv.DrainSessionRecovered(sid)
		for _, rp := range recs {
			delivered[string(rp)] = true
		}
	}
	if len(delivered) != 10 {
		t.Fatalf("expected 10 delivered before repairs, got %d", len(delivered))
	}
	if len(allRepairs) < 2 {
		t.Fatalf("expected >= 2 initial repairs, got %d", len(allRepairs))
	}

	// Deliver all initial repairs except skip all but 1 so we force a HARQ NACK!
	firstRepairWire, err := cliCodec.EncodeFrame(plainudp.DirClientToServer, sid, allRepairs[0], now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, _, _, err := srv.HandleClientWireV3(firstRepairWire, now); err != nil {
		t.Fatalf("server repair 0 failed: %v", err)
	}
	// Still missing 1 packet! Now send a bounded HARQ NACK for gen 1 asking for 1 extra repair.
	nack := plainudp.EncodeHARQNackFrame(1, 1, []uint8{7})
	nackWire, err := cliCodec.EncodeFrame(plainudp.DirClientToServer, sid, nack, now)
	if err != nil {
		t.Fatal(err)
	}
	reply, handled, _, _, _, _, _, err := srv.HandleClientWireV3(nackWire, now)
	if err != nil || !handled {
		t.Fatalf("HARQ NACK handling failed: err=%v handled=%v", err, handled)
	}
	// Feed client's own HARQ extra repair (simulating peer answering NACK -> FEC repair).
	extras := cliSend.HandleHARQNack(1, 1, now)
	if len(extras) != 1 {
		t.Fatalf("expected exactly 1 bounded HARQ extra repair, got %d (srv reply len=%d)", len(extras), len(reply))
	}
	extraWire, err := cliCodec.EncodeFrame(plainudp.DirClientToServer, sid, extras[0], now)
	if err != nil {
		t.Fatal(err)
	}
	_, h, _, _, p, _, _, err := srv.HandleClientWireV3(extraWire, now)
	if err != nil {
		t.Fatalf("server extra repair failed: %v", err)
	}
	if !h {
		delivered[string(p)] = true
	}
	_, recs := srv.DrainSessionRecovered(sid)
	for _, rp := range recs {
		delivered[string(rp)] = true
	}

	// Verify ALL 12/12 packets recovered with ZERO loss!
	for i := 0; i < 12; i++ {
		want := fmt.Sprintf("pkt-%02d", i)
		if !delivered[want] {
			t.Fatalf("missing recovered packet %q (delivered=%d/12)", want, len(delivered))
		}
	}

	// 4. Verify bounded HARQ budget refuses infinite amplification.
	totalExtra := 0
	for round := 0; round < 20; round++ {
		totalExtra += len(cliSend.HandleHARQNack(1, 10, now))
	}
	if totalExtra > 8 {
		t.Fatalf("HARQ budget exceeded: sent %d extra repairs (want <= 8)", totalExtra)
	}

	// 5. Verify server S2C EncodeServerPacketsForSession emits FEC repair frames under active loss.
	var s2cCount int
	for i := 0; i < 12; i++ {
		pkts, err := srv.EncodeServerPacketsForSession(sid, "1.1.1.1:53", []byte(fmt.Sprintf("s2c-%02d", i)), now)
		if err != nil {
			t.Fatalf("EncodeServerPacketsForSession %d: %v", i, err)
		}
		s2cCount += len(pkts)
	}
	if s2cCount <= 12 {
		t.Fatalf("expected server S2C auto-FEC to emit repair frames, got %d total packets for 12 datagrams", s2cCount)
	}

	// 6. Verify client FECReceiver ObserveSeq emits LossReport on burst gap.
	_ = cliRecv.ObserveSeq(1, now)
	lr := cliRecv.ObserveSeq(5, now.Add(100*time.Millisecond)) // burst loss of 3!
	if lr == nil {
		t.Fatal("expected ObserveSeq to emit LossReport on burst loss >= 2")
	}
	obs, lost, mb, ok := plainudp.ParseLossReportFrame(lr)
	if !ok || obs < 4 || lost != 3 || mb != 3 {
		t.Fatalf("unexpected LossReport: ok=%v obs=%d lost=%d maxBurst=%d", ok, obs, lost, mb)
	}
}
