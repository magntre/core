package mint

import (
	"errors"
	"fmt"
	"time"

	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/token"
)

type Signer interface {
	Sign(token.Claims) (token.Token, string, error)
}

type Registry interface {
	Check(target string, scopes, methods []string) (registry.Answer, int)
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
	issuer   string
	signer   Signer
	registry Registry
	now      func() time.Time
}

func New(issuer string, signer Signer, registry Registry, now func() time.Time) (*Minter, error) {
	if !syntax.IsIdentity(issuer) {
		return nil, errors.New("mint: the issuer must be a name a token can hold")
	}
	if signer == nil || registry == nil || now == nil {
		return nil, errors.New("mint: a minter needs a signer, a registry and a clock")
	}
	return &Minter{issuer: issuer, signer: signer, registry: registry, now: now}, nil
}

func (m *Minter) Mint(identity authn.Identity, request Request) (Minted, error) {
	bound := identity.CertificateThumbprint != ""
	if identity.Caller == nil || identity.Caller.UsesCertificate() != bound {
		return Minted{}, errors.New("mint: the identity does not fit a configured caller")
	}
	if err := checkForm(request); err != nil {
		return Minted{}, err
	}
	if err := m.checkGrant(identity.Caller, request); err != nil {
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

func (m *Minter) checkGrant(caller *policy.Caller, request Request) error {
	grants, gap := caller.Grants(request.Target, request.Tenant)
	switch gap {
	case policy.TargetNotGranted:
		return refuse(ReasonTargetNotGranted)
	case policy.TenantNotGranted:
		return refuse(ReasonTenantNotGranted)
	}
	var scopes []string
	for _, grant := range grants {
		scopes = append(scopes, grant.Scopes...)
	}
	switch answer, position := m.registry.Check(request.Target, scopes, request.Methods); answer {
	case registry.Held:
		return nil
	case registry.Unregistered:
		return refuse(ReasonTargetNotRegistered)
	default:
		return &Refusal{Reason: ReasonMethodNotGranted, Position: position}
	}
}
