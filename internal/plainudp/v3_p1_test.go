package plainudp

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestWireV3SizingAvoidsDropWindowAndPreservesV2Compat(t *testing.T) {
	psk := []byte("chitanda-v3-sizing-test-psk-0123456789abcdef")
	codec, err := NewCodec(psk, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cfg := SizingConfig{
		Window:        DropWindow{Lo: 312, Hi: 532},
		MaxWire:       1452,
		OuterOverhead: QUICShortHeaderSize,
		Policy:        PolicyAuto,
	}
	reasm := NewFragReassembler(2*time.Second, 64)

	// Test small (v2 fast-path), in-window (AEAD pad-up above 532), and oversized (app-layer split).
	for _, size := range []int{64, 350, 450, 1200, 2800} {
		payload := bytes.Repeat([]byte{byte(size % 251)}, size)
		pkts, err := codec.EncodePacketShaped(DirClientToServer, 777, "1.1.1.1:53", payload, now, cfg)
		if err != nil {
			t.Fatalf("size=%d: EncodePacketShaped: %v", size, err)
		}
		var assembled []byte
		for _, pkt := range pkts {
			wireLen := cfg.OuterOverhead + len(pkt)
			if cfg.Window.Contains(wireLen) {
				t.Fatalf("size=%d: wireLen=%d fell inside drop window %+v", size, wireLen, cfg.Window)
			}
			if wireLen > cfg.MaxWire {
				t.Fatalf("size=%d: wireLen=%d exceeded MaxWire %d", size, wireLen, cfg.MaxWire)
			}
			fr, err := codec.DecodeRawFrame(pkt, DirClientToServer, now)
			if err != nil {
				t.Fatalf("size=%d: DecodeRawFrame: %v", size, err)
			}
			if fr.FrameType == FrameFrag {
				body, done, err := reasm.Push(fr.SessionID, fr.Body, now)
				if err != nil {
					t.Fatalf("size=%d: FragReassembler.Push: %v", size, err)
				}
				if done {
					assembled = body
				}
			} else {
				assembled = fr.Body
			}
		}
		addr, got, err := DecodeInnerBody(assembled)
		if err != nil {
			t.Fatalf("size=%d: DecodeInnerBody: %v", size, err)
		}
		if addr != "1.1.1.1:53" || !bytes.Equal(got, payload) {
			t.Fatalf("size=%d: round-trip mismatch (addr=%q len=%d)", size, addr, len(got))
		}
	}
}

func TestRuntimeDropWindowAndPMTUCalibration(t *testing.T) {
	// Simulate an ISP middlebox that drops wire lengths in [312, 532] and has PMTU = 1380.
	trueWin := DropWindow{Lo: 312, Hi: 532}
	truePMTU := 1380

	res, err := RunCalibration(context.Background(), CalibSettings{
		MinWire:    128,
		MaxWireCap: 1472,
		Retries:    2,
		Timeout:    50 * time.Millisecond,
	}, func(_ context.Context, _ uint32, wireLen int) (bool, error) {
		if wireLen > truePMTU {
			return false, nil
		}
		if trueWin.Contains(wireLen) {
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		t.Fatalf("RunCalibration: %v", err)
	}
	if res.MaxWire < truePMTU-8 || res.MaxWire > truePMTU {
		t.Fatalf("discovered MaxWire=%d, want near %d", res.MaxWire, truePMTU)
	}
	if !res.Window.Active() || res.Window.Lo > trueWin.Lo || res.Window.Hi < trueWin.Hi-4 {
		t.Fatalf("discovered Window=%+v does not cover true %+v", res.Window, trueWin)
	}
	t.Logf("Calibrated: MaxWire=%d, Window=[%d, %d]", res.MaxWire, res.Window.Lo, res.Window.Hi)
}

func TestQUICLookHybridHandshakeShortHeaderAnd3xAntiAmpFallback(t *testing.T) {
	psk := []byte("chitanda-quic-look-psk-0123456789abcdef")
	now := time.Now()

	// 1. Client builds >=1200B Chrome-like QUIC Initial with X25519 + ML-KEM-768.
	offer, err := BuildQUICLookInitial(psk, 4242, "cloudflare.com", now)
	if err != nil {
		t.Fatalf("BuildQUICLookInitial: %v", err)
	}
	if !IsQUICLongHeader(offer.WirePacket) || len(offer.WirePacket) < QUICInitialMinSize {
		t.Fatalf("invalid QUIC Initial shape: len=%d first=0x%02x", len(offer.WirePacket), offer.WirePacket[0])
	}

	// 2. Server authenticates, encapsulates ML-KEM-768 + X25519, returns 1-RTT response.
	srvRes, err := AcceptQUICLookInitial(psk, offer.WirePacket, now)
	if err != nil {
		t.Fatalf("AcceptQUICLookInitial: %v", err)
	}
	if srvRes.SNI != "cloudflare.com" || srvRes.SessionID != 4242 {
		t.Fatalf("unexpected server result: sni=%q sid=%d", srvRes.SNI, srvRes.SessionID)
	}

	// 3. Client decapsulates and arrives at the exact same 32-byte PQ hybrid PSK!
	cliHybridPSK, err := CompleteQUICLookHandshake(psk, offer, srvRes.ResponsePacket)
	if err != nil {
		t.Fatalf("CompleteQUICLookHandshake: %v", err)
	}
	if cliHybridPSK != srvRes.HybridPSK {
		t.Fatal("client and server hybrid X25519+ML-KEM-768 PSKs do not match")
	}

	// 4. Short-header wrapping preserves per-route CID and payload.
	cid := DeriveRouteCID(cliHybridPSK[:], 4242)
	codec, _ := NewCodec(cliHybridPSK[:], "node-1")
	enc, _ := codec.EncodePacket(nil, DirClientToServer, 4242, "8.8.8.8:53", []byte("dns-query"), now)
	wrapped := WrapQUICShortHeader(nil, cid, 1, enc)
	gotCID, unwrapped, err := UnwrapQUICShortHeader(wrapped)
	if err != nil || gotCID != cid || !bytes.Equal(unwrapped, enc) {
		t.Fatalf("short-header unwrap failed: err=%v cidMatch=%v", err, gotCID == cid)
	}

	// 5. Unauthenticated prober fails auth and gets transparently relayed to real site with 3x anti-amp cap!
	fakeProbe := make([]byte, 1200)
	fakeProbe[0] = 0xC3
	if _, err := AcceptQUICLookInitial(psk, fakeProbe, now); err == nil {
		t.Fatal("unauthenticated probe should not authenticate")
	}

	// Local mock HTTP/3 site that tries to amplify 10x (sending 10x 500B packets for one 100B probe).
	mockSite, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockSite.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			_, from, err := mockSite.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for i := 0; i < 10; i++ {
				_, _ = mockSite.WriteToUDP(make([]byte, 500), from)
			}
		}
	}()

	var sentBackBytes atomic.Int64
	relay, err := NewQUICLookFallbackRelay(mockSite.LocalAddr().String(), func(_ *net.UDPAddr, data []byte) error {
		sentBackBytes.Add(int64(len(data)))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	// Send 300B probe -> max allowed response is 3 * 300 = 900B (only 1x 500B packet can pass, 2nd 500B exceeds 900B!).
	proberAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55555}
	if err := relay.Forward(context.Background(), proberAddr, make([]byte, 300)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	got := sentBackBytes.Load()
	if got == 0 || got > 300*QUICLookAntiAmpFactor {
		t.Fatalf("anti-amplification check failed: sentBack=%d (want 1..%d)", got, 300*QUICLookAntiAmpFactor)
	}
	t.Logf("Fallback relay enforced 3x anti-amp cap cleanly: probe=300B -> relayed=%dB (blocked remaining amplification)", got)
}
