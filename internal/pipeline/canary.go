package pipeline

import (
	"crypto/rand"
	"encoding/hex"
)

// NewCanary generates a random canary token of the form "vg-" + 12 lowercase hex chars.
func NewCanary() string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic("vexguard: crypto/rand failed: " + err.Error())
	}
	return "vg-" + hex.EncodeToString(buf[:])
}
