package token

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
)

const (
	algorithm     = "ML-DSA-87"
	tokenType     = "magntre+jwt"
	maxTokenBytes = 8192
	idBytes       = 16
)

var ErrTooLarge = fmt.Errorf("token: over %d bytes", maxTokenBytes)

type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type payload struct {
	Issuer       string        `json:"iss"`
	Audience     string        `json:"aud"`
	Subject      string        `json:"sub"`
	Tenant       string        `json:"tenant"`
	Methods      []string      `json:"methods"`
	IssuedAt     int64         `json:"iat"`
	Expires      int64         `json:"exp"`
	ID           string        `json:"jti"`
	Confirmation *confirmation `json:"cnf,omitzero"`
}

type confirmation struct {
	CertificateThumbprint string `json:"x5t#S384"`
}

type Signer struct {
	sign   func([]byte) ([]byte, error)
	header string
}

func NewSigner(key crypto.Signer) (*Signer, error) {
	if key == nil {
		return nil, errors.New("token: no signing key")
	}
	public, ok := key.Public().(*mldsa.PublicKey)
	if !ok || public.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("token: the signing key is not " + algorithm)
	}
	encoded, err := encodePart(header{Algorithm: algorithm, KeyID: keyID(public), Type: tokenType})
	if err != nil {
		return nil, err
	}
	sign := func(message []byte) ([]byte, error) {
		return key.Sign(rand.Reader, message, &mldsa.Options{})
	}
	return &Signer{sign: sign, header: encoded}, nil
}

func (s *Signer) Sign(claims Claims) (Token, string, error) {
	if claims.ID != "" {
		return Token{}, "", errors.New("token: the signer sets jti")
	}
	claims.ID = newID()
	if err := claims.check(); err != nil {
		return Token{}, "", err
	}
	body, err := encodePart(payloadOf(claims))
	if err != nil {
		return Token{}, "", err
	}
	input := s.header + "." + body
	if len(input)+1+base64.RawURLEncoding.EncodedLen(mldsa.MLDSA87SignatureSize) > maxTokenBytes {
		return Token{}, "", ErrTooLarge
	}
	signature, err := s.sign([]byte(input))
	if err != nil {
		return Token{}, "", fmt.Errorf("token: signing: %w", err)
	}
	if len(signature) != mldsa.MLDSA87SignatureSize {
		return Token{}, "", errors.New("token: the signing key returned a signature of another size")
	}
	compact := input + "." + base64.RawURLEncoding.EncodeToString(signature)
	return Token{compact: &compact}, claims.ID, nil
}

func payloadOf(c Claims) payload {
	p := payload{
		Issuer:   c.Issuer,
		Audience: c.Audience,
		Subject:  c.Subject,
		Tenant:   c.Tenant,
		Methods:  c.Methods,
		IssuedAt: c.IssuedAt,
		Expires:  c.Expires,
		ID:       c.ID,
	}
	if c.CertificateThumbprint != "" {
		p.Confirmation = &confirmation{CertificateThumbprint: c.CertificateThumbprint}
	}
	return p
}

func encodePart(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("token: encoding: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(encoded), nil
}

func keyID(public *mldsa.PublicKey) string {
	members := `{"alg":"` + algorithm + `","kty":"AKP","pub":"` + base64.RawURLEncoding.EncodeToString(public.Bytes()) + `"}`
	digest := sha512.Sum384([]byte(members))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func newID() string {
	var id [idBytes]byte
	rand.Read(id[:])
	return base64.RawURLEncoding.EncodeToString(id[:])
}
