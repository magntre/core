package policy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/magntre/core/internal/syntax"
)

func mldsaKey(t *testing.T, parameters mldsa.Parameters) crypto.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func selfSigned(t *testing.T, key crypto.Signer, authority bool) (der, encoded []byte) {
	t.Helper()
	return issued(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		IsCA:                  authority,
		BasicConstraintsValid: true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, key, key)
}

func issued(t *testing.T, template *x509.Certificate, subject, issuer crypto.Signer) (der, encoded []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, template, subject.Public(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCertificateThumbprint(t *testing.T) {
	der, encoded := selfSigned(t, mldsaKey(t, mldsa.MLDSA87()), false)

	got, err := CertificateThumbprint(encoded)

	if err != nil || got != syntax.SHA384(der) {
		t.Errorf("CertificateThumbprint = %q, %v", got, err)
	}
}

func TestCertificateThumbprintRefuses(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := mldsaKey(t, mldsa.MLDSA87())
	der, leaf := selfSigned(t, key, false)
	_, authority := selfSigned(t, key, true)
	smallerKey := mldsaKey(t, mldsa.MLDSA65())
	_, smaller := selfSigned(t, smallerKey, false)
	_, classical := selfSigned(t, ecdsaKey, false)
	_, unlimited := issued(t, &x509.Certificate{SerialNumber: big.NewInt(1)}, key, key)
	_, signedBySmaller := issued(t, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, key, smallerKey)

	for name, data := range map[string][]byte{
		"nothing":           nil,
		"DER":               der,
		"another PEM block": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"broken":            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der[1:]}),
		"a chain":           slices.Concat(leaf, leaf),
		"text after":        slices.Concat(leaf, []byte("more")),
		"a CA":              authority,
		"ML-DSA-65":         smaller,
		"ECDSA":             classical,
		"no key usage":      unlimited,
		"signed otherwise":  signedBySmaller,
	} {
		if got, err := CertificateThumbprint(data); err == nil || got != "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSecretDigest(t *testing.T) {
	presented := syntax.EncodeBase64(make([]byte, 32))

	got, err := SecretDigest(presented)

	if err != nil || got != syntax.SHA384([]byte(presented)) {
		t.Errorf("SecretDigest = %q, %v", got, err)
	}
}

func TestSecretDigestRefuses(t *testing.T) {
	for name, secret := range map[string]string{
		"empty":             "",
		"31 bytes":          syntax.EncodeBase64(make([]byte, 31)),
		"33 bytes":          syntax.EncodeBase64(make([]byte, 33)),
		"padded":            syntax.EncodeBase64(make([]byte, 32)) + "=",
		"with a newline":    syntax.EncodeBase64(make([]byte, 32)) + "\n",
		"not canonical":     strings.Repeat("A", 42) + "B",
		"standard alphabet": strings.Repeat("A", 42) + "+",
	} {
		if got, err := SecretDigest(secret); err == nil || got != "" {
			t.Errorf("%s: accepted", name)
		}
	}
}
