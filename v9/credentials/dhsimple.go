package credentials

import (
	"crypto/rand"
	"errors"
	"math/big"
)

type DHKey struct {
	x *big.Int
	y *big.Int

	p *big.Int
	g *big.Int
}

func (k *DHKey) PublicKey() []byte {
	if k.y == nil {
		return nil
	}
	return k.y.Bytes()
}

func (k *DHKey) PrivateKey() []byte {
	if k.x == nil {
		return nil
	}
	return k.x.Bytes()
}

func (k *DHKey) P() *big.Int {
	if k.p == nil {
		return nil
	}
	return k.p
}

func (k *DHKey) G() *big.Int {
	if k.g == nil {
		return nil
	}
	return k.g
}

func (k *DHKey) Exchange(pubKey *big.Int) (sharedKey *big.Int, err error) {
	if k.p == nil {
		err = errors.New("DHKey: shared prime not defined")
		return nil, err
	}
	return new(big.Int).Exp(pubKey, k.x, k.p), nil
}

func NewDHKey(p *big.Int, g *big.Int) *DHKey {
	x, _ := rand.Int(rand.Reader, p)
	y := new(big.Int).Exp(g, x, p)

	return &DHKey{
		x: x,
		y: y,
		p: p,
		g: g,
	}
}

func NewGroup2DHKey() *DHKey {
	p, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
	g := big.NewInt(2)

	x, _ := rand.Int(rand.Reader, p)
	y := new(big.Int).Exp(g, x, p)

	return &DHKey{
		x: x,
		y: y,
		p: p,
		g: g,
	}
}
