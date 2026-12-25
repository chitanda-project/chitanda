package quicconfig

import (
	"strings"
	"time"

	quic "github.com/quic-go/quic-go"
	h3qlog "github.com/quic-go/quic-go/http3/qlog"
)

const (
	MinInitialPacketSize     = 1200
	DefaultInitialPacketSize = 1280
	MaxInitialPacketSize     = 1452
	InitialStreamWindow      = 32 << 20
	MaxStreamWindow          = 128 << 20
	InitialConnectionWindow  = 64 << 20
	MaxConnectionWindow      = 256 << 20
)

type congestionControlSetter interface {
	SetCongestionControl(string)
}

// ApplyCC configures the per-connection QUIC congestion controller ("bbr" or
// "cubic") when built with Chitanda's BBR-patched quic-go tree. On stock
// quic-go it is a safe no-op so SDK builds and tests stay portable.
func ApplyCC(config *quic.Config, cc string) {
	if config == nil {
		return
	}
	cc = strings.ToLower(strings.TrimSpace(cc))
	if cc == "" {
		return
	}
	if setter, ok := any(config).(congestionControlSetter); ok {
		setter.SetCongestionControl(cc)
	}
}

func Client(initialPacketSize uint16) *quic.Config {
	return ClientWithCC(initialPacketSize, "")
}

func ClientWithCC(initialPacketSize uint16, cc string) *quic.Config {
	config := base(initialPacketSize)
	config.Tracer = h3qlog.DefaultConnectionTracer
	ApplyCC(config, cc)
	return config
}

func Server(initialPacketSize uint16) *quic.Config {
	return ServerWithCC(initialPacketSize, "")
}

func ServerWithCC(initialPacketSize uint16, cc string) *quic.Config {
	config := base(initialPacketSize)
	config.Allow0RTT = true
	config.Tracer = h3qlog.DefaultConnectionTracer
	ApplyCC(config, cc)
	return config
}

func base(initialPacketSize uint16) *quic.Config {
	return &quic.Config{
		InitialPacketSize:              initialPacketSize,
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIdleTimeout:                 3 * time.Minute,
		InitialStreamReceiveWindow:     InitialStreamWindow,
		MaxStreamReceiveWindow:         MaxStreamWindow,
		InitialConnectionReceiveWindow: InitialConnectionWindow,
		MaxConnectionReceiveWindow:     MaxConnectionWindow,
		MaxIncomingStreams:             1024,
		MaxIncomingUniStreams:          64,
		KeepAlivePeriod:                15 * time.Second,
		EnableDatagrams:                true,
	}
}
