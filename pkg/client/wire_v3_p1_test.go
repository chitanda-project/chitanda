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
