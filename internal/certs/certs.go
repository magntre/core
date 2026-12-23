package certs

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"

	"github.com/magntre/core/internal/syntax"
)

func Thumbprint(certificate *x509.Certificate) string {
	return syntax.SHA384(certificate.Raw)
}

func VerifiedThumbprint(connection tls.ConnectionState) string {
	chains := connection.VerifiedChains
	if len(chains) == 0 || len(chains[0]) == 0 {
		return ""
	}
	return Thumbprint(chains[0][0])
}

func CheckChain(chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return errors.New("there is no certificate")
	}
	for _, certificate := range chain {
		key, ok := certificate.PublicKey.(*mldsa.PublicKey)
		if !ok || key.Parameters() != mldsa.MLDSA87() {
			return errors.New("the certificate's key is not ML-DSA-87")
		}
		if certificate.SignatureAlgorithm != x509.MLDSA87 {
			return errors.New("the certificate is not signed with ML-DSA-87")
		}
	}
	return nil
}

func CheckCallerChain(chain []*x509.Certificate) (position int, err error) {
	if len(chain) == 0 {
		return 0, errors.New("there is no certificate")
	}
	if err := CheckCaller(chain[0]); err != nil {
		return 0, err
	}
	for i := range chain {
		if err := CheckChain(chain[i : i+1]); err != nil {
			return i, err
		}
	}
	return 0, nil
}

func CheckCaller(leaf *x509.Certificate) error {
	if leaf.IsCA {
		return errors.New("this is a CA certificate, not the certificate of a caller")
	}
	clientOnly := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if !slices.Equal(leaf.ExtKeyUsage, clientOnly) || len(leaf.UnknownExtKeyUsage) > 0 {
		return errors.New("the certificate's extended key usage must be client authentication and no other")
	}
	return nil
}
