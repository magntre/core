package policy

type permission struct {
	audience string
	tenant   string
	method   string
}

type Caller struct {
	held map[permission]bool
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
	targets int
	callers map[string]*Caller
}

func (p *Policy) Caller(name string) (*Caller, bool) {
	caller, found := p.callers[name]
	return caller, found
}

func (p *Policy) Size() (targets, callers int) {
	return p.targets, len(p.callers)
}
