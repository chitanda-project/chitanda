// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package vaes

// Width returns the active wide-AES register width in bits (512, 256, or 0
// when falling back to Go's standard library AES-NI / ARMv8 Crypto).
func Width() int { return width }
