package quicconfig

import "testing"

func TestPerformanceAndEarlyDataSettings(t *testing.T) {
	client := Client(DefaultInitialPacketSize)
	server := Server(DefaultInitialPacketSize)
	for name, config := range map[string]struct {
		stream uint64
		conn   uint64
	}{
		"client": {client.InitialStreamReceiveWindow, client.InitialConnectionReceiveWindow},
		"server": {server.InitialStreamReceiveWindow, server.InitialConnectionReceiveWindow},
	} {
		if config.stream != InitialStreamWindow || config.conn != InitialConnectionWindow {
			t.Fatalf("%s receive windows = %d/%d", name, config.stream, config.conn)
		}
	}
	if client.Allow0RTT {
		t.Fatal("client must not accept inbound 0-RTT")
	}
	if !server.Allow0RTT {
		t.Fatal("server does not allow 0-RTT")
	}
	if !client.EnableDatagrams || !server.EnableDatagrams {
		t.Fatal("QUIC datagrams are disabled")
	}
	if client.InitialPacketSize != DefaultInitialPacketSize || server.InitialPacketSize != DefaultInitialPacketSize {
		t.Fatal("QUIC initial packet size is not applied")
	}
	if client.Tracer == nil || server.Tracer == nil {
		t.Fatal("QUIC qlog tracer is not configured on both perspectives")
	}
}

func TestPerConnectionCongestionControlHelpers(t *testing.T) {
	for _, cc := range []string{"", "bbr", "cubic", "CUBIC"} {
		cli := ClientWithCC(DefaultInitialPacketSize, cc)
		srv := ServerWithCC(DefaultInitialPacketSize, cc)
		if cli == nil || srv == nil {
			t.Fatalf("ClientWithCC/ServerWithCC(%q) returned nil", cc)
		}
		// When running against Chitanda's patched quic-go, verify config carries cc.
		if getter, ok := any(cli).(interface{ CongestionControl() string }); ok {
			want := cc
			if want == "CUBIC" {
				want = "cubic"
			}
			if got := getter.CongestionControl(); got != want {
				t.Fatalf("client CongestionControl() = %q, want %q", got, want)
			}
			if cloned := cli.Clone(); any(cloned).(interface{ CongestionControl() string }).CongestionControl() != want {
				t.Fatalf("cloned CongestionControl() lost %q", want)
			}
		}
		if getter, ok := any(srv).(interface{ CongestionControl() string }); ok {
			want := cc
			if want == "CUBIC" {
				want = "cubic"
			}
			if got := getter.CongestionControl(); got != want {
				t.Fatalf("server CongestionControl() = %q, want %q", got, want)
			}
		}
	}
}
