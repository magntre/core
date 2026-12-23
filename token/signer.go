package token

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/magntre/core/internal/syntax"
)

const (
	algorithm     = "ML-DSA-87"
	keyType       = "AKP"
	tokenType     = "magntre+jwt"
	maxTokenBytes = 8192
	idBytes       = 16

	restrictedTokenType = "magntre-restricted+jwt"
)

var ErrTooLarge = fmt.Errorf("token: over %d bytes", maxTokenBytes)

type Signer struct {
	sign             func([]byte) ([]byte, error)
	header           string
	restrictedHeader string
}

func NewSigner(key crypto.Signer) (*Signer, error) {
	if key == nil {
		return nil, errors.New("token: no signing key")
	}
	public, ok := key.Public().(*mldsa.PublicKey)
	if !ok || public.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("token: the signing key is not " + algorithm)
	}
	encoded, err := encodePart(header{Algorithm: algorithm, KeyID: KeyID(public), Type: tokenType})
	if err != nil {
		return nil, err
	}
	restricted, err := encodePart(header{Algorithm: algorithm, KeyID: KeyID(public), Type: restrictedTokenType})
	if err != nil {
		return nil, err
	}
	sign := func(message []byte) ([]byte, error) {
		return key.Sign(rand.Reader, message, &mldsa.Options{})
	}
	return &Signer{sign: sign, header: encoded, restrictedHeader: restricted}, nil
}

func (s *Signer) Sign(claims Claims) (Token, string, error) {
	if claims.ID != "" {
		return Token{}, "", errors.New("token: the signer sets jti")
	}
	claims.ID = newID()
	if err := claims.check(); err != nil {
		return Token{}, "", err
	}
	wire, err := payloadOf(claims)
	if err != nil {
		return Token{}, "", err
	}
	body, err := encodePart(wire)
	if err != nil {
		return Token{}, "", err
	}
	head := s.header
	if claims.Only != nil {
		head = s.restrictedHeader
	}
	input := head + "." + body
	if len(input)+1+encodedLength(mldsa.MLDSA87SignatureSize) > maxTokenBytes {
		return Token{}, "", ErrTooLarge
	}
	signature, err := s.sign([]byte(input))
	if err != nil {
		return Token{}, "", fmt.Errorf("token: signing: %w", err)
	}
	if len(signature) != mldsa.MLDSA87SignatureSize {
		return Token{}, "", errors.New("token: the signing key returned a signature of another size")
	}
	compact := input + "." + syntax.EncodeBase64(signature)
	return Token{compact: &compact}, claims.ID, nil
}

func encodePart(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("token: encoding: %w", err)
	}
	return syntax.EncodeBase64(encoded), nil
}

func KeyID(public *mldsa.PublicKey) string {
	members := `{"alg":"` + algorithm + `","kty":"` + keyType + `","pub":"` + syntax.EncodeBase64(public.Bytes()) + `"}`
	return syntax.SHA384([]byte(members))
}

func newID() string {
	var id [idBytes]byte
	rand.Read(id[:])
	return syntax.EncodeBase64(id[:])
}
