package client

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
	"github.com/violetaini/chitanda/pkg/server"
)

type wireInspectPacketConn struct {
	net.PacketConn
	mu      sync.Mutex
	wireLen []int
}

func (w *wireInspectPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	w.mu.Lock()
	w.wireLen = append(w.wireLen, len(p))
	w.mu.Unlock()
	return w.PacketConn.WriteTo(p, addr)
}

func (w *wireInspectPacketConn) lengths() []int {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]int, len(w.wireLen))
	copy(out, w.wireLen)
	return out
}

func TestPlainUDPFECRespectsPMTUAndDropWindowEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()

	psk := []byte("chitanda-fec-sizing-e2e-psk-0123456789abcdef")
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvAddr := srvConn.LocalAddr().String()

	srv, err := server.NewPlainUDPServer(srvConn, psk, server.PlainUDPOptions{
		ServerID: "edge-fec-sizing",
		V3: server.PlainUDPV3Options{
			FECMode: "on",
			HARQ:    true,
			Cipher:  "aes-256-gcm",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetResolveUDP(func(_ context.Context, addr string) (*net.UDPAddr, error) {
		return net.ResolveUDPAddr("udp", addr)
	})
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	var inspector *wireInspectPacketConn
	pc, err := newPlainUDPConnWithOptions(ctx, srvAddr, psk, "edge-fec-sizing", PlainUDPOptions{
		FECMode: "on",
		HARQ:    true,
		Cipher:  "aes-256-gcm",
	}, func(_ context.Context, network, addr string) (net.PacketConn, error) {
		raw, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, err
		}
		inspector = &wireInspectPacketConn{PacketConn: raw}
		return inspector, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	// Configure a drop window [250..500] and a constrained PMTU MaxWire=1100.
	win := plainudp.DropWindow{Lo: 250, Hi: 500}
	const maxWire = 1100
	pc.sizingMu.Lock()
	pc.sizingCfg.MaxWire = maxWire
	pc.sizingCfg.Window = win
	pc.sizingMu.Unlock()

	// Ensure FEC sender emits repairs actively.
	pc.fecSend.OnLossReport(40, 4, 2, time.Now())

	target := echo.LocalAddr().(*net.UDPAddr)
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))

	// Send packets whose raw FEC wire size would land inside [250..500] AND an
	// oversized 1900B datagram that exceeds MaxWire=1100!
	for _, size := range []int{240, 320, 1900} {
		msg := bytes.Repeat([]byte{byte(size % 251)}, size)
		if _, err := pc.WriteTo(msg, target); err != nil {
			t.Fatalf("size=%d WriteTo: %v", size, err)
		}
		buf := make([]byte, 4096)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("size=%d ReadFrom: %v", size, err)
		}
		if !bytes.Equal(buf[:n], msg) {
			t.Fatalf("size=%d echo mismatch: got %dB want %dB", size, n, len(msg))
		}
	}

	// Verify EVERY single wire packet sent while FEC was active respected MaxWire & DropWindow.
	lens := inspector.lengths()
	if len(lens) == 0 {
		t.Fatal("expected wire packets to be recorded")
	}
	for i, wl := range lens {
		if wl > maxWire {
			t.Fatalf("wire packet %d length %d exceeded MaxWire=%d", i, wl, maxWire)
		}
		if win.Contains(wl) {
			t.Fatalf("wire packet %d length %d fell inside DropWindow %+v", i, wl, win)
		}
	}
}

func TestPlainUDPCalibCacheSharingAndPathSwitchRecalibration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := []byte("chitanda-calib-cache-psk-0123456789abcdef")

	srvConnA, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvAddrA := srvConnA.LocalAddr().(*net.UDPAddr)
	srvA, err := server.NewPlainUDPServer(srvConnA, psk, server.PlainUDPOptions{
		ServerID: "edge-calib",
		V3:       server.PlainUDPV3Options{Calibrate: true, Cipher: "aes-256-gcm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srvA.Serve(ctx) }()
	defer srvA.Close()

	srvConnB, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvAddrB := srvConnB.LocalAddr().(*net.UDPAddr)
	srvB, err := server.NewPlainUDPServer(srvConnB, psk, server.PlainUDPOptions{
		ServerID: "edge-calib",
		V3:       server.PlainUDPV3Options{Calibrate: true, Cipher: "aes-256-gcm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srvB.Serve(ctx) }()
	defer srvB.Close()

	// 1. Pre-populated shared calibration cache gives new sessions 0-RTT calibrated sizing
	//    without launching a redundant background probe burst.
	cache := newPlainUDPCalibCache(5 * time.Minute)
	wantWindow := plainudp.DropWindow{Lo: 360, Hi: 480}
	cache.Put(srvAddrA.String(), plainudp.CalibResult{MaxWire: 1340, Window: wantWindow}, time.Now())

	pc1, err := newPlainUDPConnWithOptions(ctx, srvAddrA.String(), psk, "edge-calib", PlainUDPOptions{
		Calibrate:  true,
		CalibCache: cache,
		UDPPorts:   []int{srvAddrA.Port, srvAddrB.Port},
		Cipher:     "aes-256-gcm",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pc1.Close()

	pc1.sizingMu.RLock()
	gotMax := pc1.sizingCfg.MaxWire
	gotWin := pc1.sizingCfg.Window
	pc1.sizingMu.RUnlock()
	if gotMax != 1340 || gotWin != wantWindow {
		t.Fatalf("expected immediate cached sizing (1340, %+v), got (%d, %+v)", wantWindow, gotMax, gotWin)
	}
	if runs := pc1.calibRuns.Load(); runs != 0 {
		t.Fatalf("expected 0 background calibration runs on cache hit, got %d", runs)
	}

	// 2. Migrating to path B (uncached) must invalidate old path A cache and trigger
	//    fresh background re-calibration for path B.
	pc1.setServerAddr(srvAddrB)
	pc1.onPathMigrated(srvAddrA, srvAddrB)

	if _, stillCached := cache.Get(srvAddrA.String(), time.Now()); stillCached {
		t.Fatal("expected old degraded path A cache entry to be invalidated on migration")
	}
	if runs := pc1.calibRuns.Load(); runs != 1 {
		t.Fatalf("expected 1 background re-calibration triggered on path switch to B, got %d", runs)
	}

	// 3. Verify Client.New creates and shares calibCache across ListenPacket sessions.
	cli, err := New(Config{
		Server:       srvAddrA.String(),
		PSK:          psk,
		ServerID:     "edge-calib",
		TCPTransport: TCPTransportStream,
		Calibrate:    true,
		Cipher:       "aes-256-gcm",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cli.calibCache.Put(srvAddrA.String(), plainudp.CalibResult{MaxWire: 1296, Window: plainudp.DropWindow{Lo: 200, Hi: 260}}, time.Now())

	s1, err := cli.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	s2, err := cli.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	for idx, s := range []net.PacketConn{s1, s2} {
		pc := s.(*plainUDPConn)
		pc.sizingMu.RLock()
		mw := pc.sizingCfg.MaxWire
		w := pc.sizingCfg.Window
		pc.sizingMu.RUnlock()
		if mw != 1296 || w != (plainudp.DropWindow{Lo: 200, Hi: 260}) {
			t.Fatalf("session %d did not inherit Client shared calibCache: got max=%d win=%+v", idx+1, mw, w)
		}
		if pc.calibRuns.Load() != 0 {
			t.Fatalf("session %d launched redundant calibration despite shared cache hit", idx+1)
		}
	}
}

func TestQUICCCConfigValidation(t *testing.T) {
	base := Config{
		Server:       "127.0.0.1:443",
		ServerName:   "example.com",
		PSK:          bytes.Repeat([]byte("k"), 32),
		Path:         "/secret-path-1234",
		TCPTransport: TCPTransportH3,
	}
	for _, valid := range []string{"", "bbr", "cubic", "BBR", "CUBIC"} {
		cfg := base
		cfg.QUICCC = valid
		if err := ValidateConfig(cfg); err != nil {
			t.Fatalf("ValidateConfig(%q) unexpected error: %v", valid, err)
		}
	}
	bad := base
	bad.QUICCC = "reno"
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("ValidateConfig(reno) expected error, got nil")
	}
}

func TestNewClientAutoFECCalibrateCompatWithLegacyV2Server(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Simulate an older Wire v2 server that only understands XChaCha20-Poly1305
	// plainudp.DecodePacket / EncodePacket (no v3 calibration or FEC handlers).
	psk := []byte("chitanda-v2-compat-test-psk-0123456789abcdef")
	srvCodec, err := plainudp.NewCodec(psk, "legacy-node")
	if err != nil {
		t.Fatal(err)
	}
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := srvConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			sid, target, payload, _, _, err := srvCodec.DecodePacket(buf[:n], plainudp.DirClientToServer, time.Now())
			if err != nil {
				continue // legacy v2 server ignores unknown v3 control frames
			}
			reply, err := srvCodec.EncodePacket(nil, plainudp.DirServerToClient, sid, target, payload, time.Now())
			if err != nil {
				continue
			}
			_, _ = srvConn.WriteToUDP(reply, from)
		}
	}()

	// New client with Wire v2 cipher + Auto-FEC + Calibrate enabled.
	pc, err := newPlainUDPConnWithOptions(ctx, srvConn.LocalAddr().String(), psk, "legacy-node", PlainUDPOptions{
		FECMode:   "auto",
		HARQ:      true,
		Calibrate: true,
		Cipher:    "xchacha20-poly1305",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	_ = pc.SetDeadline(time.Now().Add(4 * time.Second))
	dst := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	for i := 0; i < 5; i++ {
		msg := bytes.Repeat([]byte{byte('A' + i)}, 128)
		if _, err := pc.WriteTo(msg, dst); err != nil {
			t.Fatalf("pkt %d WriteTo: %v", i, err)
		}
		buf := make([]byte, 1024)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("pkt %d ReadFrom: %v", i, err)
		}
		if !bytes.Equal(buf[:n], msg) {
			t.Fatalf("pkt %d echo mismatch", i)
		}
	}
}

func TestAutoFECFeedbackAfterCacheHitAcrossCiphers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cipher string
		hit    bool
	}{
		{name: "aes256_uncached", cipher: "aes-256-gcm", hit: false},
		{name: "aes256_cached", cipher: "aes-256-gcm", hit: true},
		{name: "xchacha20_cached", cipher: "xchacha20-poly1305", hit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			psk := bytes.Repeat([]byte("q"), 32)
			srv, err := server.NewPlainUDPCodecWithOptions(psk, "node", server.PlainUDPV3Options{
				FECMode:   "auto",
				HARQ:      true,
				Calibrate: true,
				Cipher:    tc.cipher,
			})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			cache := newPlainUDPCalibCache(10 * time.Minute)
			if tc.hit {
				cache.PutWithRTT(conn.LocalAddr().String(), plainudp.CalibResult{MaxWire: 1340}, 80*time.Millisecond, time.Now())
			}
			pc, err := newPlainUDPConnWithOptions(context.Background(), conn.LocalAddr().String(), psk, "node", PlainUDPOptions{
				FECMode:    "auto",
				HARQ:       true,
				Calibrate:  true,
				CalibCache: cache,
				Cipher:     tc.cipher,
			}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()

			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
			var buf [4096]byte
			var count, dropped, losses int

			process := func(i int) {
				t.Helper()
				for {
					n, from, err := conn.ReadFromUDP(buf[:])
					if err != nil {
						t.Fatal(err)
					}
					now := time.Now()
					frame, err := pc.codec.DecodeRawFrame(bytes.Clone(buf[:n]), plainudp.DirClientToServer, now)
					if err != nil {
						t.Fatal(err)
					}
					isData := frame.FrameType == 0 || frame.FrameType == plainudp.FramePaddedData || frame.FrameType == plainudp.FrameFECData
					if isData && (i == 7 || i == 8) {
						dropped++
						return
					}
					reply, handled, sid, _, _, _, _, err := srv.HandleClientWireV3(buf[:n], now)
					if err != nil {
						t.Fatal(err)
					}
					if !handled {
						count++
					}
					for _, r := range append([][]byte{reply}, srv.DrainSessionReplies(sid)...) {
						if len(r) == 0 {
							continue
						}
						fr, err := pc.codec.DecodeRawFrame(r, plainudp.DirServerToClient, now)
						if err != nil {
							t.Fatal(err)
						}
						if fr.FrameType == plainudp.FrameLossReport {
							_, lost, _, _ := plainudp.ParseLossReportFrame(fr.Body)
							losses += lost
						}
						if _, err := conn.WriteToUDP(r, from); err != nil {
							t.Fatal(err)
						}
					}
					if isData {
						return
					}
				}
			}

			for i := 1; i <= 40; i++ {
				time.Sleep(5 * time.Millisecond)
				if _, err := pc.WriteTo(make([]byte, 120), dst); err != nil {
					t.Fatal(err)
				}
				process(i)
			}
			if err := pc.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := pc.ReadFrom(buf[:]); err == nil {
				t.Fatal("unexpected application reply")
			} else if nerr, ok := err.(net.Error); !ok || !nerr.Timeout() {
				t.Fatal(err)
			}
			if count != 38 || dropped != 2 || losses != 2 || !pc.fecSend.Active() {
				t.Fatalf("expected 38 delivered, 2 dropped, 2 reported losses, and active FEC; got count=%d dropped=%d losses=%d active=%v",
					count, dropped, losses, pc.fecSend.Active())
			}
		})
	}
}

func TestPlainUDPSessionSyncSurvivesFirstSyncLoss(t *testing.T) {
	for _, cipher := range []string{"aes-256-gcm", "xchacha20-poly1305"} {
		for _, dropFirst := range []bool{false, true} {
			name := cipher + "_normal"
			if dropFirst {
				name = cipher + "_drop_first_sync"
			}
			t.Run(name, func(t *testing.T) {
				psk := bytes.Repeat([]byte("q"), 32)
				srv, err := server.NewPlainUDPCodecWithOptions(psk, "node", server.PlainUDPV3Options{
					FECMode:   "auto",
					HARQ:      true,
					Calibrate: true,
					Cipher:    cipher,
				})
				if err != nil {
					t.Fatal(err)
				}
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()

				cache := newPlainUDPCalibCache(10 * time.Minute)
				cache.PutWithRTT(conn.LocalAddr().String(), plainudp.CalibResult{
					MaxWire: 1100,
					Window:  plainudp.DropWindow{Lo: 260, Hi: 480},
				}, 100*time.Millisecond, time.Now())

				pc, err := newPlainUDPConnWithOptions(context.Background(), conn.LocalAddr().String(), psk, "node", PlainUDPOptions{
					FECMode:    "auto",
					HARQ:       true,
					Calibrate:  true,
					CalibCache: cache,
					Cipher:     cipher,
				}, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()

				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
				var buf [4096]byte
				var syncCount, count, dropped, losses int

				process := func(i int) {
					t.Helper()
					for {
						n, from, err := conn.ReadFromUDP(buf[:])
						if err != nil {
							t.Fatal(err)
						}
						now := time.Now()
						frame, err := pc.codec.DecodeRawFrame(bytes.Clone(buf[:n]), plainudp.DirClientToServer, now)
						if err != nil {
							t.Fatal(err)
						}
						if frame.FrameType == plainudp.FrameSessionSync {
							syncCount++
							if dropFirst && syncCount == 1 {
								continue
							}
						}
						isData := frame.FrameType == 0 || frame.FrameType == plainudp.FramePaddedData || frame.FrameType == plainudp.FrameFECData
						if isData && (i == 7 || i == 8) {
							dropped++
							return
						}
						reply, handled, sid, _, _, _, _, err := srv.HandleClientWireV3(buf[:n], now)
						if err != nil {
							t.Fatal(err)
						}
						if !handled {
							count++
						}
						for _, r := range append([][]byte{reply}, srv.DrainSessionReplies(sid)...) {
							if len(r) == 0 {
								continue
							}
							fr, err := pc.codec.DecodeRawFrame(r, plainudp.DirServerToClient, now)
							if err != nil {
								t.Fatal(err)
							}
							if fr.FrameType == plainudp.FrameLossReport {
								_, lost, _, _ := plainudp.ParseLossReportFrame(fr.Body)
								losses += lost
							}
							if _, err := conn.WriteToUDP(r, from); err != nil {
								t.Fatal(err)
							}
						}
						if isData {
							return
						}
					}
				}

				for i := 1; i <= 40; i++ {
					time.Sleep(5 * time.Millisecond)
					if _, err := pc.WriteTo(make([]byte, 120), dst); err != nil {
						t.Fatal(err)
					}
					process(i)
				}
				if err := pc.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				if _, _, err := pc.ReadFrom(buf[:]); err == nil {
					t.Fatal("unexpected application reply")
				} else if nerr, ok := err.(net.Error); !ok || !nerr.Timeout() {
					t.Fatal(err)
				}

				if count != 38 || dropped != 2 || losses != 2 || !pc.fecSend.Active() {
					t.Fatalf("uplink feedback incomplete: sync=%d count=%d dropped=%d losses=%d active=%v",
						syncCount, count, dropped, losses, pc.fecSend.Active())
				}
				for _, size := range []int{320, 1200} {
					wires, err := srv.EncodeServerPacketsForSession(pc.sessionID, "127.0.0.1:53", make([]byte, size), time.Now())
					if err != nil || len(wires) == 0 {
						t.Fatalf("EncodeServerPacketsForSession(%d): err=%v len=%d", size, err, len(wires))
					}
					for _, p := range wires {
						if len(p) > 1100 || (len(p) >= 260 && len(p) <= 480) {
							t.Fatalf("payload=%d downlink wire=%d violated synced constraints (MaxWire=1100, Window=260..480)", size, len(p))
						}
					}
				}
			})
		}
	}
}
