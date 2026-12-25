package server

import (
	"bytes"
	"testing"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
)

func TestPlainUDPServerHARQExplicitDisableWithAutoFEC(t *testing.T) {
	// Explicit HARQ=false with FECMode="auto" must disable HARQ.
	codec, err := NewPlainUDPCodecWithOptions(
		bytes.Repeat([]byte("h"), 32),
		"node-harq-off",
		PlainUDPV3Options{FECMode: "auto", HARQ: false, Calibrate: true, Cipher: "aes-256-gcm"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if codec.harqEnabledFromOpts() {
		t.Fatal("expected harqEnabledFromOpts()=false when FECMode=auto and HARQ=false")
	}

	// Zero-value PlainUDPV3Options preserves default-on dual-stack v3 HARQ.
	zeroCodec := &PlainUDPCodec{opts: PlainUDPV3Options{}}
	if !zeroCodec.harqEnabledFromOpts() {
		t.Fatal("expected zero-value PlainUDPV3Options to default HARQ=true")
	}

	// Explicit FECMode=off always disables HARQ even if HARQ=true.
	offCodec := &PlainUDPCodec{opts: PlainUDPV3Options{FECMode: "off", HARQ: true}}
	if offCodec.harqEnabledFromOpts() {
		t.Fatal("expected FECMode=off to disable HARQ")
	}
}

func TestPlainUDPServerSessionSyncDownlinkPMTUAndDropWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	psk := bytes.Repeat([]byte("s"), 32)
	srv, err := NewPlainUDPCodecWithOptions(psk, "node-dl", PlainUDPV3Options{
		FECMode:   "auto",
		HARQ:      true,
		Calibrate: true,
		Cipher:    "aes-256-gcm",
	})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := plainudp.NewCodecAES256GCM(psk, "node-dl")
	if err != nil {
		t.Fatal(err)
	}

	const sid = uint64(4242)
	const maxWire = 1100
	win := plainudp.DropWindow{Lo: 260, Hi: 480}

	// Client announces calibrated MaxWire=1100, DropWindow=[260..480], RTT=110ms.
	syncFrame := plainudp.EncodeSessionSyncFrame(plainudp.SessionSyncInfo{
		MaxWire: maxWire,
		Window:  win,
		RTT:     110 * time.Millisecond,
		Flags:   plainudp.SessionSyncFlagFEC | plainudp.SessionSyncFlagHARQ,
	})
	syncWire, err := cli.EncodeFrame(plainudp.DirClientToServer, sid, syncFrame, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, handled, _, _, _, _, _, err := srv.HandleClientWireV3(syncWire, now); err != nil || !handled {
		t.Fatalf("HandleClientWireV3(FrameSessionSync): err=%v handled=%v", err, handled)
	}

	verifyDownlink := func(t *testing.T, label string, sizes []int) {
		t.Helper()
		reasm := plainudp.NewFragReassembler(2*time.Second, 64)
		fecRecv := plainudp.NewFECReceiver(true)
		for _, sz := range sizes {
			want := bytes.Repeat([]byte{byte(sz % 251)}, sz)
			pkts, err := srv.EncodeServerPacketsForSession(sid, "127.0.0.1:53", want, now)
			if err != nil {
				t.Fatalf("%s size=%d encode: %v", label, sz, err)
			}
			var decoded [][]byte
			for _, p := range pkts {
				if len(p) > maxWire {
					t.Fatalf("%s size=%d downlink wire len=%d exceeded synced MaxWire=%d", label, sz, len(p), maxWire)
				}
				if win.Contains(len(p)) {
					t.Fatalf("%s size=%d downlink wire len=%d fell inside synced DropWindow=%+v", label, sz, len(p), win)
				}
				fr, err := cli.DecodeRawFrame(p, plainudp.DirServerToClient, now)
				if err != nil {
					t.Fatalf("%s decode: %v", label, err)
				}
				switch fr.FrameType {
				case plainudp.FrameFECData, plainudp.FrameFECRepair:
					sym, err := plainudp.ParseFECFrame(fr.Body)
					if err != nil {
						t.Fatal(err)
					}
					dels, err := fecRecv.PushSymbol(sym, fr.FrameType == plainudp.FrameFECRepair, now)
					if err != nil {
						t.Fatal(err)
					}
					for _, d := range dels {
						if len(d) > 0 && d[0] == plainudp.FrameFrag {
							asm, done, err := reasm.Push(sid, d, now)
							if err != nil {
								t.Fatal(err)
							}
							if done {
								_, payload, err := plainudp.DecodeInnerBody(asm)
								if err != nil {
									t.Fatal(err)
								}
								decoded = append(decoded, payload)
							}
						} else {
							_, payload, err := plainudp.DecodeInnerBody(d)
							if err != nil {
								t.Fatal(err)
							}
							decoded = append(decoded, payload)
						}
					}
				case plainudp.FrameFrag:
					asm, done, err := reasm.Push(sid, fr.Body, now)
					if err != nil {
						t.Fatal(err)
					}
					if done {
						_, payload, err := plainudp.DecodeInnerBody(asm)
						if err != nil {
							t.Fatal(err)
						}
						decoded = append(decoded, payload)
					}
				default:
					_, payload, err := plainudp.DecodeInnerBody(fr.Body)
					if err != nil {
						t.Fatal(err)
					}
					decoded = append(decoded, payload)
				}
			}
			if len(decoded) != 1 || !bytes.Equal(decoded[0], want) {
				t.Fatalf("%s size=%d decoded count=%d mismatch", label, sz, len(decoded))
			}
		}
	}

	// 1. CALM (non-FEC) downlink must obey synced MaxWire & DropWindow.
	verifyDownlink(t, "calm", []int{240, 340, 1200, 1900})

	// 2. Activate server S2C FEC via LossReport and verify FEC downlink obeys synced MaxWire & DropWindow.
	lossWire, err := cli.EncodeFrame(plainudp.DirClientToServer, sid, plainudp.EncodeLossReportFrame(100, 10, 2), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, _, _, err := srv.HandleClientWireV3(lossWire, now); err != nil {
		t.Fatal(err)
	}
	verifyDownlink(t, "fec-active", []int{240, 340, 1200, 1900})
}

func TestPlainUDPServerSessionSyncRTTAdaptation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	psk := bytes.Repeat([]byte("r"), 32)
	srv, err := NewPlainUDPCodecWithOptions(psk, "node-rtt", PlainUDPV3Options{
		FECMode:   "auto",
		HARQ:      true,
		Calibrate: true,
		Cipher:    "aes-256-gcm",
	})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := plainudp.NewCodecAES256GCM(psk, "node-rtt")
	if err != nil {
		t.Fatal(err)
	}
	const sid = uint64(5150)

	// Announce 120ms RTT to server via FrameSessionSync.
	syncWire, err := cli.EncodeFrame(plainudp.DirClientToServer, sid, plainudp.EncodeSessionSyncFrame(plainudp.SessionSyncInfo{
		MaxWire: 1350,
		RTT:     120 * time.Millisecond,
		Flags:   plainudp.SessionSyncFlagFEC | plainudp.SessionSyncFlagHARQ,
	}), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, _, _, err := srv.HandleClientWireV3(syncWire, now); err != nil {
		t.Fatal(err)
	}

	// Send 10 of 12 FEC source packets for gen 1 so server's fecRecv stalls short of K=12.
	for i := 0; i < 10; i++ {
		inner, err := plainudp.EncodeInnerBody("127.0.0.1:53", []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		df := plainudp.EncodeFECDataFrame(1, uint8(i), 12, inner)
		wire, err := cli.EncodeFrame(plainudp.DirClientToServer, sid, df, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, _, _, _, err := srv.HandleClientWireV3(wire, now); err != nil {
			t.Fatal(err)
		}
	}

	// Round 1 HARQ NACK fires after RTT-adapted harqWait (~30ms for 120ms RTT).
	n1 := srv.FlushIdleFECForSession(sid, now.Add(35*time.Millisecond))
	if len(n1) != 1 {
		t.Fatalf("expected 1 server HARQ NACK at 35ms, got %d", len(n1))
	}
	// At +50ms after round 1 (85ms total), round 2 MUST NOT fire prematurely
	// because server RTT was synced to 120ms (retry spacing = 135ms)!
	if nEarly := srv.FlushIdleFECForSession(sid, now.Add(85*time.Millisecond)); len(nEarly) != 0 {
		t.Fatalf("server round-2 HARQ NACK fired prematurely at 85ms with synced 120ms RTT: got %d", len(nEarly))
	}
	// After 135ms retry spacing (175ms total), round 2 fires cleanly.
	if n2 := srv.FlushIdleFECForSession(sid, now.Add(175*time.Millisecond)); len(n2) != 1 {
		t.Fatalf("expected server round-2 HARQ NACK at 175ms, got %d", len(n2))
	}
}

func TestPlainUDPServerSessionSyncReorderedLatestWins(t *testing.T) {
	for _, order := range []string{"ordered", "reordered"} {
		t.Run(order, func(t *testing.T) {
			now := time.Now()
			key := bytes.Repeat([]byte("r"), 32)
			srv, err := NewPlainUDPCodecWithOptions(key, "demo", PlainUDPV3Options{
				FECMode:   "auto",
				HARQ:      true,
				Calibrate: true,
				Cipher:    "aes-256-gcm",
			})
			if err != nil {
				t.Fatal(err)
			}
			cli, err := plainudp.NewCodecAES256GCM(key, "demo")
			if err != nil {
				t.Fatal(err)
			}
			makeSync := func(limit int, win plainudp.DropWindow) []byte {
				body := plainudp.EncodeSessionSyncFrame(plainudp.SessionSyncInfo{
					MaxWire: limit,
					Window:  win,
					RTT:     100 * time.Millisecond,
					Flags:   plainudp.SessionSyncFlagFEC | plainudp.SessionSyncFlagHARQ,
				})
				pkt, err := cli.EncodeFrame(plainudp.DirClientToServer, 1, body, now)
				if err != nil {
					t.Fatal(err)
				}
				return pkt
			}
			first := makeSync(1452, plainudp.DropWindow{})
			last := makeSync(1100, plainudp.DropWindow{Lo: 260, Hi: 480})
			if order == "reordered" {
				first, last = last, first
			}
			for _, pkt := range [][]byte{first, last} {
				if _, handled, _, _, _, _, _, err := srv.HandleClientWireV3(pkt, now); err != nil || !handled {
					t.Fatalf("HandleClientWireV3: err=%v handled=%v", err, handled)
				}
			}
			wires, err := srv.EncodeServerPacketsForSession(1, "127.0.0.1:53", make([]byte, 1200), now)
			if err != nil || len(wires) == 0 {
				t.Fatalf("EncodeServerPacketsForSession: err=%v len=%d", err, len(wires))
			}
			for _, p := range wires {
				if len(p) > 1100 {
					t.Fatalf("order=%s: stale sync overwrote latest MaxWire=1100 (got wire=%d)", order, len(p))
				}
				if len(p) >= 260 && len(p) <= 480 {
					t.Fatalf("order=%s: stale sync overwrote latest DropWindow [260..480] (got wire=%d)", order, len(p))
				}
			}
		})
	}
}
