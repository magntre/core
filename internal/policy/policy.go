package policy

type permission struct {
	audience string
	tenant   string
	method   string
}

type Caller struct {
	name string
	held map[permission]bool
}

func (c *Caller) Name() string {
	return c.name
}

func (c *Caller) Allows(audience, tenant string, methods []string) bool {
	for _, method := range methods {
		if !c.held[permission{audience, tenant, method}] {
			return false
		}
	}
	return len(methods) > 0
}

type Policy struct {
	targets      int
	callers      map[string]*Caller
	certificates map[string]*Caller
	secrets      map[string]*Caller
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
