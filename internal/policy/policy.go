package policy

import (
	"slices"

	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/token"
)

type Server struct {
	Listen        string   `json:"listen"`
	Certificate   string   `json:"certificate"`
	Key           string   `json:"key"`
	CallerCAs     string   `json:"callerCAs"`
	SigningKey    string   `json:"signingKey"`
	PublishedKeys []string `json:"publishedKeys"`
}

type holding struct {
	target string
	tenant string
}

type Gap int

const (
	Granted Gap = iota
	TargetNotGranted
	TenantNotGranted
)

type Target struct {
	Name    string
	Address string
	Grants  []Grant
}

type Grant struct {
	Tenants []string
	Scopes  []string
	Only    token.Rule
}

func (g Grant) clone() Grant {
	return Grant{Tenants: slices.Clone(g.Tenants), Scopes: slices.Clone(g.Scopes), Only: cloneRule(g.Only)}
}

func cloneGrants(grants []Grant) []Grant {
	cloned := slices.Clone(grants)
	for i := range cloned {
		cloned[i] = cloned[i].clone()
	}
	return cloned
}

type Caller struct {
	name        string
	certificate bool
	targets     []Target
	held        map[holding][]Grant
}

func (c *Caller) Name() string {
	return c.name
}

func (c *Caller) UsesCertificate() bool {
	return c.certificate
}

func (c *Caller) Targets() []Target {
	targets := slices.Clone(c.targets)
	for i := range targets {
		targets[i].Grants = cloneGrants(targets[i].Grants)
	}
	return targets
}

func (c *Caller) hold(target, address string, granted Grant) {
	i := slices.IndexFunc(c.targets, func(held Target) bool { return held.Name == target })
	if i < 0 {
		i = len(c.targets)
		c.targets = append(c.targets, Target{Name: target, Address: address})
	}
	c.targets[i].Grants = append(c.targets[i].Grants, granted)
	for _, tenant := range granted.Tenants {
		held := holding{target, tenant}
		c.held[held] = append(c.held[held], granted)
	}
}

func (c *Caller) Grants(target, tenant string) ([]Grant, Gap) {
	if grants, found := c.held[holding{target, tenant}]; found {
		return cloneGrants(grants), Granted
	}
	if slices.ContainsFunc(c.targets, func(held Target) bool { return held.Name == target }) {
		return nil, TenantNotGranted
	}
	return nil, TargetNotGranted
}

type Policy struct {
	issuer       string
	targets      []registry.Target
	callers      map[string]*Caller
	certificates map[string]*Caller
	secrets      map[string]*Caller
	server       *Server
}

func (p *Policy) Server() (Server, bool) {
	if p.server == nil {
		return Server{}, false
	}
	server := *p.server
	server.PublishedKeys = append([]string(nil), server.PublishedKeys...)
	return server, true
}

func (p *Policy) Issuer() string {
	return p.issuer
}

func (p *Policy) Caller(name string) (*Caller, bool) {
	caller, found := p.callers[name]
	return caller, found
}

func (p *Policy) CallerOfCertificate(thumbprint string) (*Caller, bool) {
	caller, found := p.certificates[thumbprint]
	return caller, found
}

func (p *Policy) CallerOfSecret(digest string) (*Caller, bool) {
	caller, found := p.secrets[digest]
	return caller, found
}

func (p *Policy) Size() (targets, callers int) {
	return len(p.targets), len(p.callers)
}

func (p *Policy) Declarations() []registry.Target {
	declared := slices.Clone(p.targets)
	for i := range declared {
		declared[i].RegistrarCredentials = slices.Clone(declared[i].RegistrarCredentials)
		declared[i].Scopes = slices.Clone(declared[i].Scopes)
		declared[i].Marked = slices.Clone(declared[i].Marked)
	}
	return declared
}
