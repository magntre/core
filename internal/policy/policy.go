package policy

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

type Caller struct {
	name        string
	certificate bool
	held        map[permission]bool
}

func (c *Caller) Name() string {
	return c.name
}

func (c *Caller) UsesCertificate() bool {
	return c.certificate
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
