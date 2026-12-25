"""Fail-closed checks for Xray source injection anchors."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("inject_xray", Path(__file__).with_name("inject-xray.py"))
inject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inject)


SAMPLE_UDP_GO = """package inbound

import (
\t"context"
)

const (
\tudpHubCapacity           = 256
\tudpSessionPipeBufferSize = 64 * 1024
)

func (w *inboundWorker) listenUDP(ctx context.Context) (internet.Listener, error) {
\tl := &udpListener{
\t\trecvOrigDest: recvOrigDest,
\t}
\treturn l, nil
}

type udpListener struct {
\trecvOrigDest bool
\tcache        chan *udp.Packet
}

func (l *udpListener) Addr() net.Addr { return l.conn.LocalAddr() }

func (l *udpListener) readLoop() {
\toobBytes := make([]byte, 256)
\tfor {
\t\trawBytes := buffer.Extend(buf.Size)
\t\tbuffer.Resize(0, int32(n))
\t\tif buffer.IsEmpty() {
\t\t\tbuffer.Release()
\t\t\tcontinue
\t\t}
\t\tselect {
\t\tcase l.cache <- payload:
\t\tdefault:
\t\t\tpayload.Payload.Release()
\t\t}
\t}
}

func (l *udpListener) dispatchLoop() {
\tdefer func() {
\t\tfor packet := range l.cache {
\t\t\tpacket.Payload.Release()
\t\t}
\t}()
\tfor {
\t\tselect {
\t\tcase packet, ok := <-l.cache:
\t\t\tl.handlePacket(packet)
\t\t}
\t}
}
"""


class InjectionAnchorTests(unittest.TestCase):
    def test_udp_listener_budget_and_pipe_size_idempotent(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            udp_go = root / "app" / "proxyman" / "inbound" / "udp.go"
            udp_go.parent.mkdir(parents=True)
            udp_go.write_text(SAMPLE_UDP_GO, encoding="utf-8")
            inject.inject_udp_listener(root)
            result = udp_go.read_text(encoding="utf-8")
            self.assertIn("udpHubCapacity           = 8192", result)
            self.assertIn("udpSessionPipeBufferSize = 4 * 1024 * 1024", result)
            self.assertIn("UDPPacketBufferSize()", result)
            self.assertIn("reserveQueueBytes", result)
            self.assertIn("releaseQueuedPacket", result)
            inject.inject_udp_listener(root)
            self.assertEqual(udp_go.read_text(encoding="utf-8"), result)

    def test_unique_anchor_and_idempotence(self):
        original = "before\nanchor\nafter\n"
        patched = inject.replace_unique(original, "anchor", "registered\nanchor", "test")
        self.assertEqual(patched, "before\nregistered\nanchor\nafter\n")
        self.assertEqual(inject.replace_unique(patched, "anchor", "registered\nanchor", "test"), patched)

    def test_missing_and_duplicate_anchors_fail(self):
        with self.assertRaises(RuntimeError):
            inject.replace_unique("no anchor", "expected", "registered\nexpected", "test")
        with self.assertRaises(RuntimeError):
            inject.replace_unique("anchor\nanchor", "anchor", "registered\nanchor", "test")
        with self.assertRaises(RuntimeError):
            inject.replace_unique("registered\nanchor\nregistered\nanchor", "anchor", "registered\nanchor", "test")
        with self.assertRaises(RuntimeError):
            inject.replace_unique("registered\nanchor\nanchor", "anchor", "registered\nanchor", "test")

    def test_partial_previous_udp_patch_fails(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "udp.go"
            path.write_text("func (l *udpListener) releaseQueuedPacket(\nfirst", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                inject.patch_once(path, "func (l *udpListener) releaseQueuedPacket(", [("first", "second")])


if __name__ == "__main__":
    unittest.main()
