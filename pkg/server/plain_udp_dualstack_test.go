package server

import (
	"bytes"
	"testing"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
)

func TestPlainUDPDualStackAcceptsAllModesSimultaneously(t *testing.T) {
	psk := bytes.Repeat([]byte("dual-stack-test-psk-0123456789ab"), 1)
	serverID := "node-dual"
	now := time.Now()

	// Single server codec accepts Wire v2 XChaCha20, Wire v3 AES-256-GCM (VAES),
	// and QUIC Look with either cipher at the same time.
	srv, err := NewPlainUDPCodecWithOptions(psk, serverID, PlainUDPV3Options{
		QUICLook: true,
		Cipher:   "aes-256-gcm",
	})
	if err != nil {
		t.Fatalf("NewPlainUDPCodecWithOptions: %v", err)
	}

	// 1. Legacy Wire v2 client (XChaCha20-Poly1305, no QUIC Look)
	v2Client, err := plainudp.NewCodec(psk, serverID)
	if err != nil {
		t.Fatalf("NewCodec v2: %v", err)
	}
	const sidV2 = uint64(101)
	pktV2, err := v2Client.EncodePacket(nil, plainudp.DirClientToServer, sidV2, "1.1.1.1:53", []byte("hello-v2"), now)
	if err != nil {
		t.Fatalf("encode v2: %v", err)
	}
	_, handled, sID, target, payload, _, _, err := srv.HandleClientWireV3(pktV2, now)
	if err != nil || handled || sID != sidV2 || target != "1.1.1.1:53" || string(payload) != "hello-v2" {
		t.Fatalf("v2 decode failed: err=%v handled=%v sid=%d target=%q payload=%q", err, handled, sID, target, payload)
	}
	replyV2, err := srv.EncodeServerPacket(sidV2, "1.1.1.1:53", []byte("resp-v2"), now)
	if err != nil {
		t.Fatalf("reply v2: %v", err)
	}
	if _, _, rp, _, _, err := v2Client.DecodePacket(replyV2, plainudp.DirServerToClient, now); err != nil || string(rp) != "resp-v2" {
		t.Fatalf("v2 client could not decode server reply: err=%v payload=%q", err, rp)
	}

	// 2. Wire v3 raw client (AES-256-GCM / VAES, no QUIC Look)
	v3GCM, err := plainudp.NewCodecAES256GCM(psk, serverID)
	if err != nil {
		t.Fatalf("NewCodecAES256GCM: %v", err)
	}
	const sidGCM = uint64(202)
	pktGCM, err := v3GCM.EncodePacket(nil, plainudp.DirClientToServer, sidGCM, "8.8.8.8:53", []byte("hello-gcm"), now)
	if err != nil {
		t.Fatalf("encode gcm: %v", err)
	}
	_, handled, sID, target, payload, _, _, err = srv.HandleClientWireV3(pktGCM, now)
	if err != nil || handled || sID != sidGCM || target != "8.8.8.8:53" || string(payload) != "hello-gcm" {
		t.Fatalf("gcm decode failed: err=%v handled=%v sid=%d target=%q payload=%q", err, handled, sID, target, payload)
	}
	replyGCM, err := srv.EncodeServerPacket(sidGCM, "8.8.8.8:53", []byte("resp-gcm"), now)
	if err != nil {
		t.Fatalf("reply gcm: %v", err)
	}
	if _, _, rp, _, _, err := v3GCM.DecodePacket(replyGCM, plainudp.DirServerToClient, now); err != nil || string(rp) != "resp-gcm" {
		t.Fatalf("gcm client could not decode server reply: err=%v payload=%q", err, rp)
	}

	// 3. QUIC Look + XChaCha20 client on the SAME server codec
	for _, useGCM := range []bool{false, true} {
		sid := uint64(303)
		if useGCM {
			sid = 404
		}
		offer, err := plainudp.BuildQUICLookInitial(psk, sid, "cloudflare.com", now)
		if err != nil {
			t.Fatalf("BuildQUICLookInitial: %v", err)
		}
		resp, handled, rsID, _, _, _, _, err := srv.HandleClientWireV3(offer.WirePacket, now)
		if err != nil || !handled || rsID != sid || len(resp) == 0 {
			t.Fatalf("quiclook handshake failed (gcm=%v): err=%v handled=%v sid=%d resp=%d", useGCM, err, handled, rsID, len(resp))
		}
		hybridPSK, err := plainudp.CompleteQUICLookHandshake(psk, offer, resp)
		if err != nil {
			t.Fatalf("CompleteQUICLookHandshake: %v", err)
		}
		var qClient *plainudp.Codec
		if useGCM {
			qClient, err = plainudp.NewCodecAES256GCM(hybridPSK[:], serverID)
		} else {
			qClient, err = plainudp.NewCodec(hybridPSK[:], serverID)
		}
		if err != nil {
			t.Fatalf("quiclook client codec: %v", err)
		}
		cid := plainudp.DeriveRouteCID(hybridPSK[:], sid)
		inner, err := qClient.EncodePacket(nil, plainudp.DirClientToServer, sid, "9.9.9.9:53", []byte("hello-ql"), now)
		if err != nil {
			t.Fatalf("quiclook encode: %v", err)
		}
		wire := plainudp.WrapQUICShortHeader(nil, cid, 1, inner)
		_, handled, sID, target, payload, _, _, err = srv.HandleClientWireV3(wire, now)
		if err != nil || handled || sID != sid || target != "9.9.9.9:53" || string(payload) != "hello-ql" {
			t.Fatalf("quiclook decode failed (gcm=%v): err=%v handled=%v sid=%d", useGCM, err, handled, sID)
		}
		qReply, err := srv.EncodeServerPacket(sid, "9.9.9.9:53", []byte("resp-ql"), now)
		if err != nil {
			t.Fatalf("quiclook reply encode: %v", err)
		}
		_, rInner, err := plainudp.UnwrapQUICShortHeader(qReply)
		if err != nil {
			t.Fatalf("quiclook reply unwrap (gcm=%v): %v", useGCM, err)
		}
		if _, _, rp, _, _, err := qClient.DecodePacket(rInner, plainudp.DirServerToClient, now); err != nil || string(rp) != "resp-ql" {
			t.Fatalf("quiclook client could not decode reply (gcm=%v): err=%v payload=%q", useGCM, err, rp)
		}
	}
}
