package policy

import "slices"

type Server struct {
	Listen        string   `json:"listen"`
	Certificate   string   `json:"certificate"`
	Key           string   `json:"key"`
	CallerCAs     string   `json:"callerCAs"`
	SigningKey    string   `json:"signingKey"`
	PublishedKeys []string `json:"publishedKeys"`
}

type permission struct {
	target string
	tenant string
	method string
}

type Gap int

const (
	Granted Gap = iota
	TargetNotGranted
	TenantNotGranted
	MethodNotGranted
)

type Target struct {
	Name    string
	Address string
	Grants  []Grant
}

type Grant struct {
	Tenants []string
	Methods []string
}

type Caller struct {
	name        string
	certificate bool
	targets     []Target
	held        map[permission]bool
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
		grants := slices.Clone(targets[i].Grants)
		for j := range grants {
			grants[j] = Grant{Tenants: slices.Clone(grants[j].Tenants), Methods: slices.Clone(grants[j].Methods)}
		}
		targets[i].Grants = grants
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
		for _, method := range granted.Methods {
			c.held[permission{target, tenant, method}] = true
		}
	}
}

func (c *Caller) Check(target, tenant string, methods []string) (Gap, int) {
	if len(methods) == 0 {
		return MethodNotGranted, 0
	}
	for i, method := range methods {
		if !c.held[permission{target, tenant, method}] {
			return c.gap(target, tenant), i
		}
	}
	return Granted, 0
}

func (c *Caller) gap(target, tenant string) Gap {
	found := TargetNotGranted
	for held := range c.held {
		if held.target != target {
			continue
		}
		if held.tenant == tenant {
			return MethodNotGranted
		}
		found = TenantNotGranted
	}
	return found
}

type Policy struct {
	issuer       string
	targets      int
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
	server.PublishedKeys = slices.Clone(server.PublishedKeys)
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
	return p.targets, len(p.callers)
}
