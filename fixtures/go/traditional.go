package fixture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

// This source fixture is synthetic and exists only to exercise source detection.
func createLegacyExamples() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _ = ecdsa.Sign(rand.Reader, key, make([]byte, 32))
}
