package policy

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/token"
)

type document struct {
	Issuer  string        `json:"issuer"`
	Targets []targetEntry `json:"targets"`
	Callers []callerEntry `json:"callers"`
	Server  *Server       `json:"server"`
}

type targetEntry struct {
	Name            string       `json:"name"`
	Address         string       `json:"address"`
	RegisteredBy    string       `json:"registeredBy"`
	Scopes          []string     `json:"scopes"`
	CertificateOnly []string     `json:"certificateOnly"`
	Separate        []separation `json:"separate"`
}

type separation struct {
	Scopes []string `json:"scopes"`
	From   []string `json:"from"`
}

type callerEntry struct {
	Name         string   `json:"name"`
	Certificates []string `json:"certificates"`
	Secrets      []string `json:"secrets"`
	Grants       []grant  `json:"grants"`
}

type grant struct {
	Target  string         `json:"target"`
	Tenants []string       `json:"tenants"`
	Scopes  []string       `json:"scopes"`
	Only    jsontext.Value `json:"only"`
}

type mark struct {
	place  string
	target string
	separation
}

type checker struct {
	problems    []error
	targets     map[string]targetEntry
	separations []mark
	credentials map[string]bool
}

func Parse(data []byte) (*Policy, error) {
	var file document
	if err := json.Unmarshal(data, &file, json.RejectUnknownMembers(true)); err != nil {
		return nil, decodingProblem(data, err)
	}
	check := &checker{targets: map[string]targetEntry{}, credentials: map[string]bool{}}
	check.identity("issuer", file.Issuer)
	for i, target := range file.Targets {
		check.target(fmt.Sprintf("targets[%d]", i), target)
	}
	policy := &Policy{
		issuer:       file.Issuer,
		callers:      map[string]*Caller{},
		certificates: map[string]*Caller{},
		secrets:      map[string]*Caller{},
		server:       file.Server,
	}
	if file.Server != nil {
		check.server(*file.Server)
	}
	for i, entry := range file.Callers {
		place := fmt.Sprintf("callers[%d]", i)
		if policy.callers[entry.Name] != nil {
			check.refuse(place+".name", "another caller has this name")
		}
		caller := check.caller(place, entry)
		policy.callers[entry.Name] = caller
		for _, thumbprint := range entry.Certificates {
			policy.certificates[thumbprint] = caller
		}
		for _, digest := range entry.Secrets {
			policy.secrets[digest] = caller
		}
	}
	for i, target := range file.Targets {
		if policy.callers[target.RegisteredBy] == nil {
			check.refuse(fmt.Sprintf("targets[%d].registeredBy", i), "no caller has this name")
		}
		policy.targets = append(policy.targets, declaration(target, file.Callers))
	}
	if err := errors.Join(check.problems...); err != nil {
		return nil, err
	}
	return policy, nil
}

func declaration(target targetEntry, callers []callerEntry) registry.Target {
	marked := slices.Clone(target.CertificateOnly)
	for _, separate := range target.Separate {
		marked = append(append(marked, separate.Scopes...), separate.From...)
	}
	var credentials []string
	if i := slices.IndexFunc(callers, func(entry callerEntry) bool { return entry.Name == target.RegisteredBy }); i >= 0 {
		credentials = slices.Concat(callers[i].Certificates, callers[i].Secrets)
	}
	return registry.Target{
		Name:                 target.Name,
		Registrar:            target.RegisteredBy,
		RegistrarCredentials: credentials,
		Scopes:               target.Scopes,
		Marked:               marked,
	}
}

func decodingProblem(data []byte, err error) error {
	rule := "a value has the wrong type"
	var offset int64
	if semantic, found := errors.AsType[*json.SemanticError](err); found {
		offset = semantic.ByteOffset
		if errors.Is(err, json.ErrUnknownName) {
			rule = "unknown member"
		}
	} else if syntactic, found := errors.AsType[*jsontext.SyntacticError](err); found {
		offset = syntactic.ByteOffset
		rule = "not valid JSON"
		if errors.Is(err, jsontext.ErrDuplicateName) {
			rule = "a member is repeated"
		}
	} else {
		return errors.New("not valid JSON")
	}
	rest := bytes.TrimLeft(data[min(offset, int64(len(data))):], " \t\r\n,:")
	line := 1 + bytes.Count(data[:len(data)-len(rest)], []byte("\n"))
	return fmt.Errorf("line %d: %s", line, rule)
}

func (c *checker) refuse(place, rule string) {
	c.problems = append(c.problems, fmt.Errorf("%s: %s", place, rule))
}

func (c *checker) identity(place, value string) {
	if !syntax.IsIdentity(value) {
		c.refuse(place, fmt.Sprintf("must be 1 to %d ASCII characters from 0x21 to 0x7E", syntax.MaxIdentityBytes))
	}
}

func (c *checker) listed(place string, values []string) {
	if len(values) == 0 {
		c.refuse(place, "must not be empty")
	}
}

func (c *checker) server(server Server) {
	if !isAddress(server.Listen) {
		c.refuse("server.listen", "must be a host and a port")
	}
	c.path("server.certificate", server.Certificate)
	c.path("server.key", server.Key)
	c.path("server.callerCAs", server.CallerCAs)
	c.path("server.signingKey", server.SigningKey)
	for i, path := range server.PublishedKeys {
		c.path(fmt.Sprintf("server.publishedKeys[%d]", i), path)
	}
}

func (c *checker) path(place, value string) {
	if !filepath.IsAbs(value) {
		c.refuse(place, "must be an absolute path")
	}
}

func (c *checker) scopesOf(place string, target targetEntry, scopes []string) {
	for i, scope := range scopes {
		if !slices.Contains(target.Scopes, scope) {
			c.refuse(fmt.Sprintf("%s[%d]", place, i), "not a scope the target lists")
		}
	}
}

func (c *checker) target(place string, target targetEntry) {
	c.identity(place+".name", target.Name)
	if _, taken := c.targets[target.Name]; taken {
		c.refuse(place+".name", "another target has this name")
	} else {
		c.targets[target.Name] = target
	}
	if !isAddress(target.Address) {
		c.refuse(place+".address", "must be a host and a port")
	}
	c.listed(place+".scopes", target.Scopes)
	for i, scope := range target.Scopes {
		c.identity(fmt.Sprintf("%s.scopes[%d]", place, i), scope)
	}
	c.scopesOf(place+".certificateOnly", target, target.CertificateOnly)
	for i, separate := range target.Separate {
		at := fmt.Sprintf("%s.separate[%d]", place, i)
		c.listed(at+".scopes", separate.Scopes)
		c.listed(at+".from", separate.From)
		c.scopesOf(at+".scopes", target, separate.Scopes)
		c.scopesOf(at+".from", target, separate.From)
		if slices.ContainsFunc(separate.Scopes, func(scope string) bool { return slices.Contains(separate.From, scope) }) {
			c.refuse(at, "a scope is in both lists")
		}
		c.separations = append(c.separations, mark{at, target.Name, separate})
	}
}

func isAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || !syntax.IsIdentity(host) || strings.ContainsAny(host, "/?#@") {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number > 0
}

func (c *checker) caller(place string, entry callerEntry) *Caller {
	c.identity(place+".name", entry.Name)
	if (len(entry.Certificates) == 0) == (len(entry.Secrets) == 0) {
		c.refuse(place, "must have certificates or secrets, one kind only")
	}
	c.digests(place+".certificates", entry.Certificates)
	c.digests(place+".secrets", entry.Secrets)

	caller := &Caller{name: entry.Name, certificate: len(entry.Certificates) > 0, held: map[holding][]Grant{}}
	granted := map[string]map[string]string{}
	for i, grant := range entry.Grants {
		c.grant(fmt.Sprintf("%s.grants[%d]", place, i), entry, grant, caller, granted)
	}
	c.keptApart(granted)
	return caller
}

func (c *checker) digests(place string, values []string) {
	for i, value := range values {
		at := fmt.Sprintf("%s[%d]", place, i)
		switch {
		case !syntax.IsSHA384(value):
			c.refuse(at, "must be a SHA-384 in base64url without padding")
		case c.credentials[value]:
			c.refuse(at, "listed before")
		}
		c.credentials[value] = true
	}
}

func (c *checker) grant(place string, entry callerEntry, grant grant, caller *Caller, granted map[string]map[string]string) {
	c.listed(place+".tenants", grant.Tenants)
	for i, tenant := range grant.Tenants {
		c.identity(fmt.Sprintf("%s.tenants[%d]", place, i), tenant)
	}
	c.listed(place+".scopes", grant.Scopes)
	only := c.only(place+".only", grant.Only)
	target, found := c.targets[grant.Target]
	if !found {
		c.refuse(place+".target", "no target has this name")
		return
	}
	c.scopesOf(place+".scopes", target, grant.Scopes)
	if granted[grant.Target] == nil {
		granted[grant.Target] = map[string]string{}
	}
	for i, scope := range grant.Scopes {
		at := fmt.Sprintf("%s.scopes[%d]", place, i)
		if len(entry.Certificates) == 0 && slices.Contains(target.CertificateOnly, scope) {
			c.refuse(at, "only a certificate caller may hold this scope")
		}
		granted[grant.Target][scope] = at
	}
	caller.hold(grant.Target, target.Address, Grant{Tenants: grant.Tenants, Scopes: grant.Scopes, Only: only})
	if only != nil {
		c.fits(place+".only", caller, grant.Target, grant.Tenants)
	}
}

func (c *checker) only(place string, value jsontext.Value) token.Rule {
	if value == nil {
		return nil
	}
	rule, err := token.ParseRule(value)
	if err != nil {
		c.refuse(place, fmt.Sprintf("must name dimensions of 1 to %d ASCII characters from 0x21 to 0x7E, "+
			"each with equals, prefix or both, as lists of values that are not empty", syntax.MaxIdentityBytes))
		return nil
	}
	return canonical(rule)
}

func (c *checker) fits(place string, caller *Caller, target string, tenants []string) {
	for _, tenant := range tenants {
		_, encoded, err := Union(restrictions(caller.held[holding{target, tenant}]))
		if err != nil || len(encoded) > maxRestrictionBytes {
			c.refuse(place, fmt.Sprintf("the only of one caller for one target and tenant take at most %d bytes", maxRestrictionBytes))
			return
		}
	}
}

func (c *checker) keptApart(granted map[string]map[string]string) {
	held := func(target string, scopes []string) (string, bool) {
		for _, scope := range scopes {
			if place, found := granted[target][scope]; found {
				return place, true
			}
		}
		return "", false
	}
	for _, mark := range c.separations {
		one, holdsOne := held(mark.target, mark.Scopes)
		other, holdsOther := held(mark.target, mark.From)
		if holdsOne && holdsOther && one != other {
			c.refuse(one+" and "+other, "no caller may hold both, by "+mark.place)
		}
	}
}
