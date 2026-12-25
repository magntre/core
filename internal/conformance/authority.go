package conformance

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	backdate = time.Hour
	lifetime = 24 * time.Hour
)

type authority struct {
	certificate *x509.Certificate
	key         *mldsa.PrivateKey
}

func newAuthority(name string, now time.Time) (*authority, error) {
	issued, err := create(&x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, now)
	if err != nil {
		return nil, err
	}
	return &authority{certificate: issued.Leaf, key: issued.PrivateKey.(*mldsa.PrivateKey)}, nil
}

func (a *authority) server(host string, now time.Time) (tls.Certificate, error) {
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "server"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if address := net.ParseIP(host); address != nil {
		template.IPAddresses = []net.IP{address}
	} else {
		template.DNSNames = []string{host}
	}
	return create(template, a, now)
}

func (a *authority) caller(now time.Time) (tls.Certificate, error) {
	return create(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "caller"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, a, now)
}

func (a *authority) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.certificate)
	return pool
}

func (a *authority) write(path string) error {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.certificate.Raw})
	return os.WriteFile(path, block, 0o644)
}

func create(template *x509.Certificate, issuer *authority, now time.Time) (tls.Certificate, error) {
	return createKeyed(template, issuer, now, mldsa.MLDSA87())
}

func createKeyed(template *x509.Certificate, issuer *authority, now time.Time, parameters mldsa.Parameters) (tls.Certificate, error) {
	key, err := mldsa.GenerateKey(parameters)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("conformance: a key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("conformance: a serial number: %w", err)
	}
	template.SerialNumber = serial
	template.NotBefore = now.Add(-backdate)
	template.NotAfter = now.Add(lifetime)
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.certificate, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("conformance: a certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("conformance: a certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

type authorities struct {
	core    *authority
	callers *authority
}

func newAuthorities(now time.Time) (authorities, error) {
	core, err := newAuthority("conformance core CA", now)
	if err != nil {
		return authorities{}, err
	}
	callers, err := newAuthority("conformance caller CA", now)
	if err != nil {
		return authorities{}, err
	}
	return authorities{core: core, callers: callers}, nil
}

func (a authorities) write(dir string) error {
	if err := a.core.write(filepath.Join(dir, "core-ca.pem")); err != nil {
		return fmt.Errorf("conformance: the CA of the core: %w", err)
	}
	if err := a.callers.write(filepath.Join(dir, "caller-ca.pem")); err != nil {
		return fmt.Errorf("conformance: the CA of caller certificates: %w", err)
	}
	return nil
}
