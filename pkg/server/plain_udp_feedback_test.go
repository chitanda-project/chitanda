package server

import (
	"testing"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
)

func TestPlainUDPServerFECInterleavedSessions(t *testing.T) {
	key := make([]byte, 32)
	srv, err := NewPlainUDPCodecWithOptions(key, "", PlainUDPV3Options{FECMode: "auto", HARQ: true})
	if err != nil {
		t.Fatal(err)
	}
	peers := make([]*plainudp.Codec, 2)
	for i := range peers {
		peers[i], err = plainudp.NewCodecAES256GCM(key)
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	var counts [2]uint64
	for i := 1; i <= 18; i++ {
		for j, peer := range peers {
			sid := uint64(j + 101)
			var wire []byte
			switch i {
			case 1:
				wire, err = peer.EncodeCalibProbe(sid, 1, 128, 0, now)
			case 2:
				wire, err = peer.EncodePathProbe(sid, 2, 0, now.UnixNano(), now)
			case 16:
				wire, err = peer.EncodeFrame(plainudp.DirClientToServer, sid, plainudp.EncodeLossReportFrame(16, 0, 0), now)
			case 17:
				wire, err = peer.EncodeFrame(plainudp.DirClientToServer, sid, plainudp.EncodeHARQNackFrame(1, 1, nil), now)
			default:
				wire, err = peer.EncodePacket(nil, plainudp.DirClientToServer, sid, "127.0.0.1:53", []byte{byte(i)}, now)
			}
			if err != nil {
				t.Fatal(err)
			}
			// One session really loses a packet. The other stays clean.
			if i == 7 && j == 1 {
				continue
			}
			reply, handled, got, _, _, _, _, err := srv.HandleClientWireV3(wire, now)
			if err != nil || got != sid {
				t.Fatalf("session %d packet %d: %v", sid, i, err)
			}
			if (i == 16 || i == 17) && (len(reply) != 0 || len(srv.DrainSessionReplies(sid)) != 0) {
				t.Fatal("feedback triggered a report")
			}
			check := func(packet []byte) plainudp.DecodedFrame {
				t.Helper()
				fr, err := peer.DecodeRawFrame(packet, plainudp.DirServerToClient, now)
				counts[j]++
				if err != nil || fr.SessionID != sid || fr.Seq != counts[j] {
					t.Fatalf("session %d: seq=%d want=%d err=%v", sid, fr.Seq, counts[j], err)
				}
				return fr
			}
			if i == 18 {
				n, lost, burst, ok := plainudp.ParseLossReportFrame(check(reply).Body)
				if !ok || n != 18 || lost != j || burst != j {
					t.Fatalf("session %d: observed=%d lost=%d burst=%d", sid, n, lost, burst)
				}
			} else if len(reply) > 0 {
				check(reply)
			}
			if !handled {
				pkts, err := srv.EncodeServerPacketsForSession(sid, "127.0.0.1:53", []byte{byte(i)}, now)
				if err != nil || len(pkts) != 1 {
					t.Fatalf("unexpected replies: count=%d err=%v", len(pkts), err)
				}
				if check(pkts[0]).FrameType != 0 {
					t.Fatal("clean feedback activated FEC")
				}
			}
		}
		if i == 15 {
			now = now.Add(time.Second)
		}
	}
}
