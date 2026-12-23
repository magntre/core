package authn

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"time"

	"github.com/magntre/core/internal/certs"
	"github.com/magntre/core/internal/policy"
)

const secretPrefix = "Secret "

type Directory interface {
	CallerOfCertificate(thumbprint string) (*policy.Caller, bool)
	CallerOfSecret(digest string) (*policy.Caller, bool)
}

type Identity struct {
	Caller                *policy.Caller
	CertificateThumbprint string
}

type Authenticator struct {
	directory Directory
	now       func() time.Time
}

func New(directory Directory, now func() time.Time) (*Authenticator, error) {
	if directory == nil || now == nil {
		return nil, errors.New("authn: an authenticator needs a directory and a clock")
	}
	return &Authenticator{directory: directory, now: now}, nil
}

func (a *Authenticator) Authenticate(connection tls.ConnectionState, authorization []string) (Identity, error) {
	if !connection.HandshakeComplete {
		return Identity{}, refuse(ReasonNoHandshake)
	}
	if len(connection.PeerCertificates) == 0 {
		return a.bySecret(authorization)
	}
	if len(authorization) > 0 {
		return Identity{}, refuse(ReasonBothCredentials)
	}
	return a.byCertificate(connection.VerifiedChains)
}

func (a *Authenticator) bySecret(authorization []string) (Identity, error) {
	if len(authorization) == 0 {
		return Identity{}, refuse(ReasonNoCredential)
	}
	if len(authorization) != 1 {
		return Identity{}, refuse(ReasonMalformedAuthorization)
	}
	secret, spelled := strings.CutPrefix(authorization[0], secretPrefix)
	digest, err := policy.SecretDigest(secret)
	if !spelled || err != nil {
		return Identity{}, refuse(ReasonMalformedAuthorization)
	}
	caller, found := a.directory.CallerOfSecret(digest)
	if !found {
		return Identity{}, refuse(ReasonUnknownSecret)
	}
	return Identity{Caller: caller}, nil
}

func (a *Authenticator) byCertificate(chains [][]*x509.Certificate) (Identity, error) {
	leaf, err := a.acceptableLeaf(chains)
	if err != nil {
		return Identity{}, err
	}
	thumbprint := certs.Thumbprint(leaf)
	caller, found := a.directory.CallerOfCertificate(thumbprint)
	if !found {
		return Identity{}, &Refusal{Reason: ReasonUnknownCertificate, Thumbprint: thumbprint}
	}
	return Identity{Caller: caller, CertificateThumbprint: thumbprint}, nil
}

func (a *Authenticator) acceptableLeaf(chains [][]*x509.Certificate) (*x509.Certificate, error) {
	now := a.now()
	var first *Refusal
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		refusal := checkChain(chain, now)
		if refusal == nil {
			return chain[0], nil
		}
		if first == nil {
			refusal.Thumbprint = certs.Thumbprint(chain[0])
			first = refusal
		}
	}
	if first == nil {
		return nil, refuse(ReasonUnverifiedCertificate)
	}
	return nil, first
}

func checkChain(chain []*x509.Certificate, now time.Time) *Refusal {
	for i, certificate := range chain {
		if now.Before(certificate.NotBefore) {
			return &Refusal{Reason: ReasonCertificateNotYetValid, Position: i, Date: certificate.NotBefore}
		}
		if now.After(certificate.NotAfter) {
			return &Refusal{Reason: ReasonCertificateExpired, Position: i, Date: certificate.NotAfter}
		}
	}
	if err := certs.CheckCaller(chain[0]); err != nil {
		return &Refusal{Reason: ReasonCertificateRules, Rule: err}
	}
	for i := range chain {
		if err := certs.CheckChain(chain[i : i+1]); err != nil {
			return &Refusal{Reason: ReasonCertificateRules, Position: i, Rule: err}
		}
	}
	return nil
}
