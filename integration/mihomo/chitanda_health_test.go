package outbound

import (
	"context"
	C "github.com/metacubex/mihomo/constant"
	"runtime"
	"testing"
)

func TestChitandaStreamHealthMark(t *testing.T) {
	normal := context.Background()
	auto := C.WithAutoHealth(normal)
	c := &Chitanda{option: &ChitandaOption{Transport: "stream"}}
	if c.canMarkHealth(auto, "tcp") != (runtime.GOOS == "linux") || c.canMarkHealth(normal, "tcp") || c.canMarkHealth(auto, "udp") {
		t.Fatal("unexpected health check scope")
	}
	for _, tr := range []string{"h2", "h3", "auto", "plain-h1"} {
		c.option.Transport = tr
		if c.canMarkHealth(auto, "tcp") {
			t.Fatalf("marked %s", tr)
		}
	}
	c.option.Transport = "stream"
	c.option.RoutingMark = 23
	if c.canMarkHealth(auto, "tcp") {
		t.Fatal("explicit routing mark overwritten")
	}
	c.option.RoutingMark = 0
	c.option.DialerProxy = "upstream"
	if c.canMarkHealth(auto, "tcp") {
		t.Fatal("chained proxy marked")
	}
	if ecmpHealthMark != 0x45434843 {
		t.Fatal("ECMPilot mark changed")
	}
}
