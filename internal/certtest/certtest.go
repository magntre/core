package certtest

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

const Host = "core.example"

type Issued struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
	chain       [][]byte
}

func (i Issued) TLS() tls.Certificate {
	return tls.Certificate{Certificate: i.chain, PrivateKey: i.Key}
}

func (i Issued) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(i.Certificate)
	return pool
}

func Key(t testing.TB, parameters mldsa.Parameters) crypto.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func Root(t testing.TB, key crypto.Signer) Issued {
	t.Helper()
	return issue(t, authority("root"), key, nil)
}

func Intermediate(t testing.TB, key crypto.Signer, issuer Issued) Issued {
	t.Helper()
	return issue(t, authority("intermediate"), key, &issuer)
}

func Leaf(t testing.TB, key crypto.Signer, issuer Issued, usages ...x509.ExtKeyUsage) Issued {
	t.Helper()
	return issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "leaf"},
		DNSNames:    []string{Host},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: usages,
	}, key, &issuer)
}

func authority(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func issue(t testing.TB, template *x509.Certificate, key crypto.Signer, issuer *Issued) Issued {
	t.Helper()
	template.SerialNumber = big.NewInt(1)
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(time.Hour)
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.Certificate, issuer.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	chain := [][]byte{der}
	if issuer != nil {
		chain = append(chain, issuer.chain...)
	}
	return Issued{Certificate: certificate, Key: key, chain: chain}
}
