package token

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func Sign(msg []byte) ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(msg)
	return rsa.SignPKCS1v15(rand.Reader, key, 0, h[:])
}
