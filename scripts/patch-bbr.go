package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// patch-bbr.go installs Chitanda's BBR congestion controller into a vendored
// github.com/quic-go/quic-go tree and wires per-connection quic-cc selection
// ("bbr" default, "cubic" override via Config.SetCongestionControl or
// CHITANDA_QUIC_CC=cubic fallback).
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: patch-bbr.go /path/to/chitanda")
		os.Exit(2)
	}
	coreDir := os.Args[1]
	quicDir := filepath.Join("vendor", "github.com", "quic-go", "quic-go")

	copyFile(
		filepath.Join(coreDir, "scripts", "vendor-bbr", "bbr_sender.go.txt"),
		filepath.Join(quicDir, "internal", "congestion", "bbr_sender.go"),
	)
	copyFile(
		filepath.Join(coreDir, "scripts", "vendor-bbr", "chitanda_cc.go.txt"),
		filepath.Join(quicDir, "chitanda_cc.go"),
	)

	patchInterfaceConfig(filepath.Join(quicDir, "interface.go"))
	patchPopulateConfig(filepath.Join(quicDir, "config.go"))
	patchSentPacketHandler(filepath.Join(quicDir, "internal", "ackhandler", "sent_packet_handler.go"))
	patchConnection(filepath.Join(quicDir, "connection.go"))

	fmt.Println("Installed Chitanda BBR congestion controller and per-connection quic-cc support into vendored quic-go")
}

func copyFile(srcPath, dstPath string) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", srcPath, err)
		os.Exit(1)
	}
	if err := os.WriteFile(dstPath, raw, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", dstPath, err)
		os.Exit(1)
	}
}

func readFile(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", path, err)
		os.Exit(1)
	}
	return string(raw)
}

func writeFile(path, content string) {
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", path, err)
		os.Exit(1)
	}
}

func patchInterfaceConfig(path string) {
	content := readFile(path)
	if strings.Contains(content, "congestionControl string") {
		return
	}
	anchor := "\tTracer func(ctx context.Context, isClient bool, connID ConnectionID) qlogwriter.Trace"
	if strings.Count(content, anchor) != 1 {
		fmt.Fprintf(os.Stderr, "%s: expected 1 Config.Tracer anchor, found %d\n", path, strings.Count(content, anchor))
		os.Exit(1)
	}
	updated := strings.Replace(content, anchor, anchor+"\n\tcongestionControl string", 1)
	writeFile(path, updated)
}

func patchPopulateConfig(path string) {
	content := readFile(path)
	if strings.Contains(content, "congestionControl:") {
		return
	}
	anchor := "\t\tTracer:                           config.Tracer,"
	if strings.Count(content, anchor) != 1 {
		fmt.Fprintf(os.Stderr, "%s: expected 1 populateConfig Tracer anchor, found %d\n", path, strings.Count(content, anchor))
		os.Exit(1)
	}
	updated := strings.Replace(content, anchor, anchor+"\n\t\tcongestionControl:                config.congestionControl,", 1)
	writeFile(path, updated)
}

func patchSentPacketHandler(path string) {
	content := readFile(path)
	changed := false

	if !strings.Contains(content, "\tcongestionControl string") {
		structAnchor := "\tcongestion congestion.SendAlgorithmWithDebugInfos"
		if strings.Count(content, structAnchor) != 1 {
			fmt.Fprintf(os.Stderr, "%s: expected 1 sentPacketHandler congestion field, found %d\n", path, strings.Count(content, structAnchor))
			os.Exit(1)
		}
		content = strings.Replace(content, structAnchor, structAnchor+"\n\tcongestionControl string", 1)
		changed = true
	}

	if !strings.Contains(content, "func NewSentPacketHandlerWithCC(") {
		oldSig := `func NewSentPacketHandler(
	initialPN protocol.PacketNumber,
	initialMaxDatagramSize protocol.ByteCount,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	clientAddressValidated bool,
	enableECN bool,
	ignorePacketsBelow func(protocol.PacketNumber),
	pers protocol.Perspective,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
) SentPacketHandler {`
		if strings.Count(content, oldSig) != 1 {
			fmt.Fprintf(os.Stderr, "%s: expected 1 NewSentPacketHandler signature, found %d\n", path, strings.Count(content, oldSig))
			os.Exit(1)
		}
		newSig := oldSig + `
	return NewSentPacketHandlerWithCC(
		initialPN,
		initialMaxDatagramSize,
		rttStats,
		connStats,
		clientAddressValidated,
		enableECN,
		ignorePacketsBelow,
		pers,
		qlogger,
		logger,
		"",
	)
}

func NewSentPacketHandlerWithCC(
	initialPN protocol.PacketNumber,
	initialMaxDatagramSize protocol.ByteCount,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	clientAddressValidated bool,
	enableECN bool,
	ignorePacketsBelow func(protocol.PacketNumber),
	pers protocol.Perspective,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
	congestionControl string,
) SentPacketHandler {`
		content = strings.Replace(content, oldSig, newSig, 1)
		changed = true
	}

	for _, oldCall := range []string{
		"congestion := congestion.NewCubicSender(\n",
		"congestion := congestion.NewDefaultSender(\n",
	} {
		if strings.Contains(content, oldCall) {
			content = strings.Replace(content, oldCall, "congestion := congestion.NewSenderForCC(\n\t\tcongestionControl,\n", 1)
			changed = true
		}
	}

	if !strings.Contains(content, "\t\tcongestionControl:              congestionControl,") {
		initAnchor := "\t\tcongestion:                     congestion,"
		if strings.Count(content, initAnchor) != 1 {
			fmt.Fprintf(os.Stderr, "%s: expected 1 sentPacketHandler congestion init, found %d\n", path, strings.Count(content, initAnchor))
			os.Exit(1)
		}
		content = strings.Replace(content, initAnchor, initAnchor+"\n\t\tcongestionControl:              congestionControl,", 1)
		changed = true
	}

	for _, oldMig := range []string{
		"h.congestion = congestion.NewCubicSender(\n",
		"h.congestion = congestion.NewDefaultSender(\n",
	} {
		if strings.Contains(content, oldMig) {
			content = strings.Replace(content, oldMig, "h.congestion = congestion.NewSenderForCC(\n\t\th.congestionControl,\n", 1)
			changed = true
		}
	}

	if !strings.Contains(content, "congestion.NewSenderForCC(\n\t\tcongestionControl,") ||
		!strings.Contains(content, "congestion.NewSenderForCC(\n\t\th.congestionControl,") {
		fmt.Fprintf(os.Stderr, "%s: failed to wire congestion.NewSenderForCC in NewSentPacketHandlerWithCC and MigratedPath\n", path)
		os.Exit(1)
	}

	if changed {
		writeFile(path, content)
	}
}

func patchConnection(path string) {
	content := readFile(path)
	if strings.Count(content, "ackhandler.NewSentPacketHandlerWithCC(") == 2 {
		return
	}
	serverOld := `	s.sentPacketHandler = ackhandler.NewSentPacketHandler(
		0,
		protocol.ByteCount(s.config.InitialPacketSize),
		s.rttStats,
		&s.connStats,
		clientAddressValidated,
		s.conn.capabilities().ECN,
		s.receivedPacketHandler.IgnorePacketsBelow,
		s.perspective,
		s.qlogger,
		s.logger,
	)`
	serverNew := `	s.sentPacketHandler = ackhandler.NewSentPacketHandlerWithCC(
		0,
		protocol.ByteCount(s.config.InitialPacketSize),
		s.rttStats,
		&s.connStats,
		clientAddressValidated,
		s.conn.capabilities().ECN,
		s.receivedPacketHandler.IgnorePacketsBelow,
		s.perspective,
		s.qlogger,
		s.logger,
		s.config.CongestionControl(),
	)`
	clientOld := `	s.sentPacketHandler = ackhandler.NewSentPacketHandler(
		initialPacketNumber,
		protocol.ByteCount(s.config.InitialPacketSize),
		s.rttStats,
		&s.connStats,
		false, // has no effect
		s.conn.capabilities().ECN,
		s.receivedPacketHandler.IgnorePacketsBelow,
		s.perspective,
		s.qlogger,
		s.logger,
	)`
	clientNew := `	s.sentPacketHandler = ackhandler.NewSentPacketHandlerWithCC(
		initialPacketNumber,
		protocol.ByteCount(s.config.InitialPacketSize),
		s.rttStats,
		&s.connStats,
		false, // has no effect
		s.conn.capabilities().ECN,
		s.receivedPacketHandler.IgnorePacketsBelow,
		s.perspective,
		s.qlogger,
		s.logger,
		s.config.CongestionControl(),
	)`
	if strings.Count(content, serverOld) != 1 || strings.Count(content, clientOld) != 1 {
		fmt.Fprintf(os.Stderr, "%s: expected server (%d) and client (%d) NewSentPacketHandler calls\n",
			path, strings.Count(content, serverOld), strings.Count(content, clientOld))
		os.Exit(1)
	}
	content = strings.Replace(content, serverOld, serverNew, 1)
	content = strings.Replace(content, clientOld, clientNew, 1)
	writeFile(path, content)
}
