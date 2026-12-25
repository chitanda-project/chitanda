package client

import (
	"net"
	"testing"
	"time"

	"github.com/violetaini/chitanda/internal/plainudp"
)

type feedbackPackets struct {
	regressionPackets
	writes [][]byte
}

func (f *feedbackPackets) WriteTo(b []byte, _ net.Addr) (int, error) {
	f.writes = append(f.writes, append([]byte(nil), b...))
	return len(b), nil
}

func TestPlainUDPClientFECFeedbackSequence(t *testing.T) {
	now := time.Now()
	key := make([]byte, 32)
	server, err := plainudp.NewCodecAES256GCM(key)
	if err != nil {
		t.Fatal(err)
	}
	client, err := plainudp.NewCodecAES256GCM(key)
	if err != nil {
		t.Fatal(err)
	}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	packets := &feedbackPackets{regressionPackets: regressionPackets{server: addr}}
	c := &plainUDPConn{sessionID: 1, codec: client, serverAddr: addr, conn: packets, fecRecv: plainudp.NewFECReceiver(true)}
	// Start a due window without sleeping. The first 15 wire slots are
	// ordinary traffic, then two feedback packets and one final datagram.
	for i := 1; i <= 18; i++ {
		var wire []byte
		switch i {
		case 16:
			wire, err = server.EncodeFrame(plainudp.DirServerToClient, 1, plainudp.EncodeLossReportFrame(16, 0, 0), now)
		case 17:
			wire, err = server.EncodeFrame(plainudp.DirServerToClient, 1, plainudp.EncodeHARQNackFrame(1, 1, nil), now)
		default:
			wire, err = server.EncodePacket(nil, plainudp.DirServerToClient, 1, "127.0.0.1:53", []byte{byte(i)}, now)
		}
		if err != nil {
			t.Fatal(err)
		}
		if i <= 15 {
			c.fecRecv.ObserveSeq(uint64(i), now.Add(-time.Second))
		} else {
			packets.packets = append(packets.packets, wire)
		}
	}
	var buf [16]byte
	if n, _, err := c.ReadFrom(buf[:]); err != nil || n != 1 || buf[0] != 18 {
		t.Fatalf("data not delivered: n=%d err=%v", n, err)
	}
	if len(packets.writes) != 1 {
		t.Fatalf("got %d reports", len(packets.writes))
	}
	fr, err := server.DecodeRawFrame(packets.writes[0], plainudp.DirClientToServer, now)
	if err != nil {
		t.Fatal(err)
	}
	n, lost, burst, ok := plainudp.ParseLossReportFrame(fr.Body)
	if !ok || n != 18 || lost != 0 || burst != 0 {
		t.Fatalf("observed=%d lost=%d burst=%d", n, lost, burst)
	}
}
