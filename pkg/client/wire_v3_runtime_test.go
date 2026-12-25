package client

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/violetaini/chitanda/pkg/server"
)

func TestPlainUDPV3RuntimeQUICLookVAESAndCalibration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start local UDP echo server.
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

	psk := []byte("chitanda-v3-runtime-e2e-psk-0123456789abcdef")

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvAddr := srvConn.LocalAddr().String()

	srv, err := server.NewPlainUDPServer(srvConn, psk, server.PlainUDPOptions{
		ServerID: "edge-v3",
		V3: server.PlainUDPV3Options{
			QUICLook:  true,
			FECMode:   "auto",
			HARQ:      true,
			Calibrate: true,
			Cipher:    "aes-256-gcm",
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

	// Connect Wire v3 client (QUIC Look PQ 1-RTT + VAES AES-256-GCM + Calibration + Auto-FEC).
	pc, err := newPlainUDPConnWithOptions(ctx, srvAddr, psk, "edge-v3", PlainUDPOptions{
		QUICLook:  true,
		LookName:  "cloudflare.com",
		FECMode:   "auto",
		HARQ:      true,
		Calibrate: true,
		Cipher:    "aes-256-gcm",
	}, nil, nil)
	if err != nil {
		t.Fatalf("newPlainUDPConnWithOptions: %v", err)
	}
	defer pc.Close()

	target := echo.LocalAddr().(*net.UDPAddr)
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))

	for _, size := range []int{42, 420, 1900} {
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
	t.Logf("Wire v3 E2E passed! cipher=%s fecKernel=%s", pc.codec.ActiveCipher(), server.ActiveFECKernel())
}
