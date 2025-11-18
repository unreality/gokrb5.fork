package credentials

import (
	"crypto/rsa"
	"crypto/x509"
	"math/big"
)

type PKInitCredentials struct {
	Certificate *x509.Certificate
	PrivateKey  *rsa.PrivateKey

	DHKey   *DHKey
	DHNonce *big.Int
}
