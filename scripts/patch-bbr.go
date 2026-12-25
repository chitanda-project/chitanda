package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// patch-bbr.go installs Chitanda's BBR congestion controller into a vendored
// github.com/quic-go/quic-go tree and wires sent_packet_handler.go to use
// congestion.NewDefaultSender (BBR by default, CHITANDA_QUIC_CC=cubic fallback).
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: patch-bbr.go /path/to/chitanda")
		os.Exit(2)
	}
	coreDir := os.Args[1]
	srcPath := filepath.Join(coreDir, "scripts", "vendor-bbr", "bbr_sender.go.txt")
	dstPath := filepath.Join("vendor", "github.com", "quic-go", "quic-go", "internal", "congestion", "bbr_sender.go")
	bbrBytes, err := os.ReadFile(srcPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", srcPath, err)
		os.Exit(1)
	}
	if err := os.WriteFile(dstPath, bbrBytes, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", dstPath, err)
		os.Exit(1)
	}

	sphPath := filepath.Join("vendor", "github.com", "quic-go", "quic-go", "internal", "ackhandler", "sent_packet_handler.go")
	raw, err := os.ReadFile(sphPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", sphPath, err)
		os.Exit(1)
	}
	content := string(raw)
	if !strings.Contains(content, "congestion.NewDefaultSender(") {
		count := strings.Count(content, "congestion.NewCubicSender(")
		if count == 0 {
			fmt.Fprintf(os.Stderr, "%s: expected congestion.NewCubicSender call(s), found 0\n", sphPath)
			os.Exit(1)
		}
		updated := strings.ReplaceAll(content, "congestion.NewCubicSender(", "congestion.NewDefaultSender(")
		if err := os.WriteFile(sphPath, []byte(updated), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", sphPath, err)
			os.Exit(1)
		}
	}
	fmt.Println("Installed Chitanda BBR congestion controller into vendored quic-go")
}
