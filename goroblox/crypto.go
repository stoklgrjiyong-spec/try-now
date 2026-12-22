package roblox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"time"

	"github.com/google/uuid"
)

// ClientRegisterPayload holds the keypair registration body for /rotating-client-service/v1/register.
type ClientRegisterPayload struct {
	Identifier string `json:"identifier"`
	Key        string `json:"key"`
}

// SecureAuthIntent matches Roblox's HBA secureAuthenticationIntent object.
type SecureAuthIntent struct {
	ClientPublicKey      string `json:"clientPublicKey"`
	ClientEpochTimestamp int64  `json:"clientEpochTimestamp"`
	ServerNonce          string `json:"serverNonce"`
	SAISignature         string `json:"saiSignature"`
}

// GenerateClientRegisterPayload creates an ephemeral P-256 keypair and formats its PKIX DER key.
func GenerateClientRegisterPayload() (*ClientRegisterPayload, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal PKIX public key: %w", err)
	}
	return &ClientRegisterPayload{
		Identifier: uuid.New().String(),
		Key:        base64.StdEncoding.EncodeToString(der),
	}, nil
}

// BuildSAI generates an ephemeral ECDSA P-256 keypair and signs "<spki>|<ts>|<nonce>".
func BuildSAI(nonce string, now time.Time) (*SecureAuthIntent, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate SAI key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal SAI public key: %w", err)
	}
	spki := base64.StdEncoding.EncodeToString(der)
	ts := now.Unix()
	msg := fmt.Sprintf("%s|%d|%s", spki, ts, nonce)
	digest := sha256.Sum256([]byte(msg))

	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign SAI payload: %w", err)
	}

	rawSig := make([]byte, 64)
	r.FillBytes(rawSig[:32])
	s.FillBytes(rawSig[32:])

	return &SecureAuthIntent{
		ClientPublicKey:      spki,
		ClientEpochTimestamp: ts,
		ServerNonce:          nonce,
		SAISignature:         base64.StdEncoding.EncodeToString(rawSig),
	}, nil
}

// SolvePowMod computes y = A^(2^T) mod N via T repeated modular squarings.
func SolvePowMod(aStr, nStr string, t int) (string, error) {
	if t < 0 {
		return "", fmt.Errorf("invalid PoW iterations T=%d", t)
	}
	a, ok := new(big.Int).SetString(aStr, 10)
	if !ok {
		return "", fmt.Errorf("invalid PoW base A")
	}
	n, ok := new(big.Int).SetString(nStr, 10)
	if !ok || n.Sign() <= 0 {
		return "", fmt.Errorf("invalid PoW modulus N")
	}

	y := new(big.Int).Mod(a, n)
	for i := 0; i < t; i++ {
		y.Mul(y, y)
		y.Mod(y, n)
	}
	return y.String(), nil
}
