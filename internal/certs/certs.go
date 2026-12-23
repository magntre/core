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

func CheckServerChain(chain []*x509.Certificate) error {
	if err := CheckChain(chain); err != nil {
		return err
	}
	if chain[0].IsCA {
		return errors.New("this is a CA certificate, not the certificate of a server")
	}
	if !usedOnlyFor(chain[0], x509.ExtKeyUsageServerAuth) {
		return errors.New("the certificate's extended key usage must be server authentication and no other")
	}
	return nil
}

func CheckCaller(leaf *x509.Certificate) error {
	if leaf.IsCA {
		return errors.New("this is a CA certificate, not the certificate of a caller")
	}
	if !usedOnlyFor(leaf, x509.ExtKeyUsageClientAuth) {
		return errors.New("the certificate's extended key usage must be client authentication and no other")
	}
	return nil
}

func usedOnlyFor(leaf *x509.Certificate, usage x509.ExtKeyUsage) bool {
	return slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{usage}) && len(leaf.UnknownExtKeyUsage) == 0
}
