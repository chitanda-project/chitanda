package outbound

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
)

// ECHC is distinct from ECMPilot's own probe mark (ECMP).
const ecmpHealthMark = 0x45434843

func (c *Chitanda) canMarkHealth(ctx context.Context, network string) bool {
	o := c.option
	return runtime.GOOS == "linux" && o.Transport == "stream" &&
		(network == "tcp" || network == "tcp4") && C.IsAutoHealth(ctx) &&
		o.RoutingMark == 0 && dialer.DefaultRoutingMark.Load() == 0 &&
		o.DialerProxy == "" && o.DialerForAPI == nil && dialer.DefaultSocketHook == nil
}

// Never mark pooled sockets, which can carry subsequent user traffic.
// Recheck presence on each scheduled dial so ECMPilot can start after Mihomo.
func (c *Chitanda) dialChitanda(ctx context.Context, network, address string) (net.Conn, error) {
	if c.canMarkHealth(ctx, network) {
		if info, err := os.Stat("/var/run/ecmp-optimizer/status.json"); err == nil && info.Mode().IsRegular() {
			opts := append(c.DialOptions(), dialer.WithRoutingMark(ecmpHealthMark))
			conn, err := dialer.DialContext(ctx, network, address, opts...)
			// An unprivileged agent may see the status file but lack SO_MARK.
			if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
				return conn, err
			}
		}
	}
	return c.dialer.DialContext(ctx, network, address)
}
