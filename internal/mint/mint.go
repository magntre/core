package mint

import (
	"errors"
	"fmt"
	"time"

	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/token"
)

type Signer interface {
	Sign(token.Claims) (token.Token, string, error)
}

type Request struct {
	Target  string
	Tenant  string
	Methods []string
}

type Minted struct {
	Token     token.Token
	ID        string
	ExpiresIn time.Duration
}

type Minter struct {
	issuer string
	signer Signer
	now    func() time.Time
}

func New(issuer string, signer Signer, now func() time.Time) (*Minter, error) {
	if !syntax.IsIdentity(issuer) {
		return nil, errors.New("mint: the issuer must be a name a token can hold")
	}
	if signer == nil || now == nil {
		return nil, errors.New("mint: a minter needs a signer and a clock")
	}
	return &Minter{issuer: issuer, signer: signer, now: now}, nil
}

func (m *Minter) Mint(identity authn.Identity, request Request) (Minted, error) {
	bound := identity.CertificateThumbprint != ""
	if identity.Caller == nil || identity.Caller.UsesCertificate() != bound {
		return Minted{}, errors.New("mint: the identity does not fit a configured caller")
	}
	if err := checkForm(request); err != nil {
		return Minted{}, err
	}
	if err := checkGrant(identity.Caller, request); err != nil {
		return Minted{}, err
	}
	issued := m.now().Unix()
	lifetime := syntax.LongestLifetime(bound)
	signed, id, err := m.signer.Sign(token.Claims{
		Issuer:                m.issuer,
		Audience:              request.Target,
		Subject:               identity.Caller.Name(),
		Tenant:                request.Tenant,
		Methods:               request.Methods,
		IssuedAt:              issued,
		Expires:               issued + lifetime,
		CertificateThumbprint: identity.CertificateThumbprint,
	})
	if errors.Is(err, token.ErrTooLarge) {
		return Minted{}, refuse(ReasonTokenTooLarge)
	}
	if err != nil {
		return Minted{}, fmt.Errorf("mint: signing: %w", err)
	}
	return Minted{Token: signed, ID: id, ExpiresIn: time.Duration(lifetime) * time.Second}, nil
}

func checkForm(request Request) error {
	if !syntax.IsIdentity(request.Target) {
		return refuse(ReasonMalformedTarget)
	}
	if !syntax.IsIdentity(request.Tenant) {
		return refuse(ReasonMalformedTenant)
	}
	if len(request.Methods) == 0 || len(request.Methods) > syntax.MaxMethods {
		return refuse(ReasonMalformedMethods)
	}
	for i, method := range request.Methods {
		if !syntax.IsMethodPath(method) {
			return &Refusal{Reason: ReasonMalformedMethod, Position: i}
		}
	}
	return nil
}

func checkGrant(caller *policy.Caller, request Request) error {
	gap, position := caller.Check(request.Target, request.Tenant, request.Methods)
	switch gap {
	case policy.Granted:
		return nil
	case policy.TargetNotGranted:
		return refuse(ReasonTargetNotGranted)
	case policy.TenantNotGranted:
		return refuse(ReasonTenantNotGranted)
	default:
		return &Refusal{Reason: ReasonMethodNotGranted, Position: position}
	}
}
