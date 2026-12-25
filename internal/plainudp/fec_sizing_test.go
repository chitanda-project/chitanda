package plainudp

import (
	"bytes"
	"testing"
	"time"
)

func TestEncodeFECFrameShapedAvoidsDropWindowAndRespectsPMTU(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	psk := bytes.Repeat([]byte("fec-sizing-key-0123456789abcdef!"), 1)
	codec, err := NewCodecAES256GCM(psk, "edge-sizing")
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Drop window [300..600], MaxWire=1280 -> FEC data & repair frames
	// that land inside [300..600] MUST be padded to 601B using trailing pad
	// (no FrameFrag wrapper), remaining 100% compatible with ParseFECFrame.
	cfg := SizingConfig{
		Window:        DropWindow{Lo: 300, Hi: 600},
		MaxWire:       1280,
		OuterOverhead: QUICShortHeaderSize,
		Policy:        PolicyAuto,
	}
	ctrl := NewAutoFECController(AutoFECConfig{Mode: FECModeOn, GenK: 4, EnableHARQ: true})
	sender := NewFECSender(ctrl)
	sender.OnLossReport(40, 4, 2, now)
	recv := NewFECReceiver(true)

	var expected [][]byte
	for i := 0; i < 4; i++ {
		inner, err := EncodeInnerBody("8.8.8.8:53", bytes.Repeat([]byte{byte('a' + i)}, 350))
		if err != nil {
			t.Fatal(err)
		}
		expected = append(expected, inner)
		df, rfs, used := sender.WrapData(inner, now)
		if !used {
			t.Fatalf("pkt %d: expected active FEC", i)
		}
		allFrames := append([][]byte{df}, rfs...)
		for j, rawFrame := range allFrames {
			pkts, err := codec.EncodeFECFrameShaped(DirClientToServer, 77, rawFrame, now, cfg)
			if err != nil {
				t.Fatalf("pkt %d frame %d EncodeFECFrameShaped: %v", i, j, err)
			}
			if len(pkts) != 1 {
				t.Fatalf("expected single trailing-padded FEC packet, got %d fragments", len(pkts))
			}
			wireLen := cfg.OuterOverhead + len(pkts[0])
			if wireLen > cfg.MaxWire || cfg.Window.Contains(wireLen) {
				t.Fatalf("wireLen=%d violated MaxWire=%d or Window=%+v", wireLen, cfg.MaxWire, cfg.Window)
			}
			fr, err := codec.DecodeRawFrame(pkts[0], DirClientToServer, now)
			if err != nil {
				t.Fatalf("DecodeRawFrame: %v", err)
			}
			if fr.FrameType != FrameFECData && fr.FrameType != FrameFECRepair {
				t.Fatalf("expected direct FEC frame type (backward-compatible trailing pad), got 0x%x", fr.FrameType)
			}
			sym, err := ParseFECFrame(fr.Body)
			if err != nil {
				t.Fatalf("ParseFECFrame: %v", err)
			}
			// Drop source index 1 to prove padded repair recovers it!
			if fr.FrameType == FrameFECData && sym.Index == 1 {
				continue
			}
			deliveries, err := recv.PushSymbol(sym, fr.FrameType == FrameFECRepair, now)
			if err != nil {
				t.Fatalf("PushSymbol: %v", err)
			}
			for _, d := range deliveries {
				if _, _, err := DecodeInnerBody(d); err != nil {
					t.Fatalf("DecodeInnerBody on delivered FEC payload failed: %v", err)
				}
			}
		}
	}

	// Case 2: Oversized 2200B datagram with MaxWire=1200 and Window=[400..550].
	// SplitInnerBodyForFEC splits before FEC so every single FEC data & repair
	// wire packet stays <= 1200 and avoids [400..550], and dropping 1 fragment
	// is recovered via GF(256) + reassembled cleanly!
	cfgLarge := SizingConfig{
		Window:  DropWindow{Lo: 400, Hi: 550},
		MaxWire: 1200,
		Policy:  PolicyAuto,
	}
	bigPayload := bytes.Repeat([]byte("0123456789abcdef"), 138) // 2208B
	bigInner, err := EncodeInnerBody("1.1.1.1:443", bigPayload)
	if err != nil {
		t.Fatal(err)
	}
	pieces, err := codec.SplitInnerBodyForFEC(bigInner, cfgLarge)
	if err != nil {
		t.Fatalf("SplitInnerBodyForFEC: %v", err)
	}
	if len(pieces) < 2 {
		t.Fatalf("expected >= 2 fragments for 2208B payload under MaxWire=1200, got %d", len(pieces))
	}

	ctrl2 := NewAutoFECController(AutoFECConfig{Mode: FECModeOn, GenK: 4, EnableHARQ: true})
	sender2 := NewFECSender(ctrl2)
	sender2.OnLossReport(40, 4, 2, now)
	recv2 := NewFECReceiver(true)
	reasm := NewFragReassembler(2*time.Second, 64)

	var fecWire [][]byte
	for _, piece := range pieces {
		df, rfs, used := sender2.WrapData(piece, now)
		if !used {
			t.Fatal("expected active FEC")
		}
		for _, f := range append([][]byte{df}, rfs...) {
			pkts, err := codec.EncodeFECFrameShaped(DirClientToServer, 88, f, now, cfgLarge)
			if err != nil {
				t.Fatalf("EncodeFECFrameShaped large: %v", err)
			}
			fecWire = append(fecWire, pkts...)
		}
	}
	for _, rf := range sender2.FlushIdle(now.Add(20*time.Millisecond), 12*time.Millisecond) {
		pkts, err := codec.EncodeFECFrameShaped(DirClientToServer, 88, rf, now, cfgLarge)
		if err != nil {
			t.Fatalf("EncodeFECFrameShaped flush: %v", err)
		}
		fecWire = append(fecWire, pkts...)
	}

	var assembledOut []byte
	droppedFirst := false
	for _, wire := range fecWire {
		if len(wire) > cfgLarge.MaxWire || cfgLarge.Window.Contains(len(wire)) {
			t.Fatalf("large FEC wire packet len=%d violated MaxWire=%d / Window=%+v", len(wire), cfgLarge.MaxWire, cfgLarge.Window)
		}
		fr, err := codec.DecodeRawFrame(wire, DirClientToServer, now)
		if err != nil {
			t.Fatalf("DecodeRawFrame: %v", err)
		}
		// Drop the very first data fragment to prove GF(256) recovers it!
		if fr.FrameType == FrameFECData && !droppedFirst {
			droppedFirst = true
			continue
		}
		sym, err := ParseFECFrame(fr.Body)
		if err != nil {
			t.Fatalf("ParseFECFrame: %v", err)
		}
		deliveries, err := recv2.PushSymbol(sym, fr.FrameType == FrameFECRepair, now)
		if err != nil {
			t.Fatalf("PushSymbol: %v", err)
		}
		for _, d := range deliveries {
			if len(d) > 0 && d[0] == FrameFrag {
				asm, done, err := reasm.Push(88, d, now)
				if err != nil {
					t.Fatalf("reasm.Push: %v", err)
				}
				if done {
					assembledOut = asm
				}
			}
		}
	}
	if len(assembledOut) == 0 {
		t.Fatal("failed to recover and reassemble oversized datagram after dropping fragment 0")
	}
	gotAddr, gotPayload, err := DecodeInnerBody(assembledOut)
	if err != nil {
		t.Fatalf("DecodeInnerBody assembled: %v", err)
	}
	if gotAddr != "1.1.1.1:443" || !bytes.Equal(gotPayload, bigPayload) {
		t.Fatalf("assembled datagram mismatch: addr=%q len=%d want=%d", gotAddr, len(gotPayload), len(bigPayload))
	}

	// Case 3: Split-only window where Window.Hi >= MaxWire forces packets < Window.Lo.
	cfgSplit := SizingConfig{
		Window:  DropWindow{Lo: 700, Hi: 1300},
		MaxWire: 1200,
		Policy:  PolicySplit,
	}
	splitPieces, err := codec.SplitInnerBodyForFEC(bigInner, cfgSplit)
	if err != nil {
		t.Fatalf("SplitInnerBodyForFEC split-below: %v", err)
	}
	ctrl3 := NewAutoFECController(AutoFECConfig{Mode: FECModeOn, GenK: 4, EnableHARQ: true})
	sender3 := NewFECSender(ctrl3)
	sender3.OnLossReport(40, 4, 2, now)
	for _, piece := range splitPieces {
		df, rfs, _ := sender3.WrapData(piece, now)
		for _, f := range append([][]byte{df}, rfs...) {
			pkts, err := codec.EncodeFECFrameShaped(DirClientToServer, 99, f, now, cfgSplit)
			if err != nil {
				t.Fatalf("EncodeFECFrameShaped split: %v", err)
			}
			for _, pkt := range pkts {
				if len(pkt) >= cfgSplit.Window.Lo || len(pkt) > cfgSplit.MaxWire {
					t.Fatalf("split-below packet len=%d violated Window.Lo=%d / MaxWire=%d", len(pkt), cfgSplit.Window.Lo, cfgSplit.MaxWire)
				}
			}
		}
	}
}
