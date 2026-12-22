package policy

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/magntre/core/internal/syntax"
)

const secretBytes = 32

func CertificateThumbprint(data []byte) (string, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
		return "", errors.New("expected one certificate in PEM and nothing else")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", errors.New("not a certificate")
	}
	if certificate.IsCA {
		return "", errors.New("this is a CA certificate, not the certificate of a caller")
	}
	key, ok := certificate.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA87() {
		return "", errors.New("the certificate's key is not ML-DSA-87")
	}
	return syntax.SHA384(certificate.Raw), nil
}

func SecretDigest(secret string) (string, error) {
	if decoded, ok := syntax.DecodeBase64(secret); !ok || len(decoded) != secretBytes {
		return "", errors.New("a secret is 32 random bytes as 43 base64url characters")
	}
	return syntax.SHA384([]byte(secret)), nil
}
