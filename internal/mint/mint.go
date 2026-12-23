package mint

import (
	"errors"
	"fmt"
	"maps"
	"slices"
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
	Check(target string, scopes, methods []string) (registry.Answer, int, registry.Snapshot)
}

type Request struct {
	Target  string
	Tenant  string
	Methods []string
}

type Minted struct {
	Token      token.Token
	ID         string
	ExpiresIn  time.Duration
	Dimensions []string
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
	only, err := m.checkGrant(identity.Caller, request)
	if err != nil {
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
		Only:                  only,
	})
	if errors.Is(err, token.ErrTooLarge) {
		return Minted{}, refuse(ReasonTokenTooLarge)
	}
	if err != nil {
		return Minted{}, fmt.Errorf("mint: signing: %w", err)
	}
	expiresIn := time.Duration(lifetime) * time.Second
	return Minted{Token: signed, ID: id, ExpiresIn: expiresIn, Dimensions: dimensionsOf(only)}, nil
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

func (m *Minter) checkGrant(caller *policy.Caller, request Request) ([]token.Rule, error) {
	grants, gap := caller.Grants(request.Target, request.Tenant)
	switch gap {
	case policy.TargetNotGranted:
		return nil, refuse(ReasonTargetNotGranted)
	case policy.TenantNotGranted:
		return nil, refuse(ReasonTenantNotGranted)
	}
	var scopes []string
	for _, grant := range grants {
		scopes = append(scopes, grant.Scopes...)
	}
	switch answer, position, held := m.registry.Check(request.Target, scopes, request.Methods); answer {
	case registry.Held:
		return restriction(grants, held, request.Methods)
	case registry.Unregistered:
		return nil, refuse(ReasonTargetNotRegistered)
	default:
		return nil, &Refusal{Reason: ReasonMethodNotGranted, Position: position}
	}
}

func restriction(grants []policy.Grant, held registry.Snapshot, methods []string) ([]token.Rule, error) {
	var only []token.Rule
	var first string
	for i, method := range methods {
		rules, encoded, err := policy.Union(rulesFor(grants, held, method))
		if err != nil {
			return nil, fmt.Errorf("mint: %w", err)
		}
		if i == 0 {
			only, first = rules, encoded
		} else if encoded != first {
			return nil, &Refusal{Reason: ReasonRestrictedDifferently, Position: i}
		}
	}
	for i, method := range methods {
		for _, dimension := range dimensionsOf(only) {
			if !held.Enforces(dimension, method) {
				return nil, &Refusal{Reason: ReasonRestrictionNotEnforced, Position: i, Dimension: dimension}
			}
		}
	}
	return only, nil
}

func rulesFor(grants []policy.Grant, held registry.Snapshot, method string) []token.Rule {
	var rules []token.Rule
	for _, grant := range grants {
		if !slices.ContainsFunc(grant.Scopes, func(scope string) bool { return held.Holds(scope, method) }) {
			continue
		}
		if grant.Only == nil {
			return nil
		}
		rules = append(rules, grant.Only)
	}
	return rules
}

func dimensionsOf(rules []token.Rule) []string {
	var names []string
	for _, rule := range rules {
		names = slices.AppendSeq(names, maps.Keys(rule))
	}
	slices.Sort(names)
	return slices.Compact(names)
}
