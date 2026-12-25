// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build arm64 && !purego

package fec

func amxKernels() []kernel { return nil }

func sumRuns(dsts, srcs, coeffs [][]byte, l int) { panic("fec: no kernel adds many sources") }
