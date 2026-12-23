package token

import (
	"encoding/base64"
	"strings"
	"testing"
)

const marker = "MARKER"

func validClaims() Claims {
	return Claims{
		Issuer:   "core",
		Audience: "target",
		Subject:  "caller",
		Tenant:   "tenant-1",
		Methods:  []string{"/example.v1.Service/Method"},
		IssuedAt: 1_800_000_000,
		Expires:  1_800_000_060,
		ID:       "identifier",
	}
}

func thumbprint() string {
	return base64.RawURLEncoding.EncodeToString(make([]byte, 48))
}

func TestClaimsAccepted(t *testing.T) {
	cases := map[string]func(*Claims){
		"as they are":         func(*Claims) {},
		"shortest identity":   func(c *Claims) { c.Tenant = "!" },
		"longest identity":    func(c *Claims) { c.Tenant = strings.Repeat("~", 128) },
		"sixteen methods":     func(c *Claims) { c.Methods = repeat("/a.S/M", 16) },
		"repeated method":     func(c *Claims) { c.Methods = repeat("/a.S/M", 2) },
		"no package":          func(c *Claims) { c.Methods = []string{"/Service/Method"} },
		"underscores":         func(c *Claims) { c.Methods = []string{"/_a.b_2.S_/_m1"} },
		"shortest lifetime":   func(c *Claims) { c.Expires = c.IssuedAt + 1 },
		"longest bound":       func(c *Claims) { c.CertificateThumbprint, c.Expires = thumbprint(), c.IssuedAt+300 },
		"longest without cnf": func(c *Claims) { c.Expires = c.IssuedAt + 60 },
		"restricted":          func(c *Claims) { c.Only = []Rule{{"example.name": {Equals: []string{"a"}}}} },
	}
	for name, change := range cases {
		claims := validClaims()
		change(&claims)
		if err := claims.check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClaimsRefused(t *testing.T) {
	identities := map[string]func(*Claims, string){
		"iss":    func(c *Claims, v string) { c.Issuer = v },
		"aud":    func(c *Claims, v string) { c.Audience = v },
		"sub":    func(c *Claims, v string) { c.Subject = v },
		"tenant": func(c *Claims, v string) { c.Tenant = v },
		"jti":    func(c *Claims, v string) { c.ID = v },
	}
	values := map[string]string{
		"empty":      "",
		"too long":   marker + strings.Repeat("a", 129-len(marker)),
		"space":      marker + " ",
		"delete":     marker + "\x7f",
		"newline":    marker + "\n",
		"multi-byte": marker + "é",
	}
	for claim, set := range identities {
		for name, value := range values {
			claims := validClaims()
			set(&claims, value)
			assertRefused(t, claim+" "+name, claim, claims)
		}
	}

	paths := []string{
		"", "a.S/M", "/a.S", "/a.S/", "//M", "/a..S/M", "/.S/M", "/a./M", "/1a.S/M", "/a.S/1M",
		"/a.S/M/" + marker, "/a.S/M ", "/a.S/M\n", "/a-b.S/M", "/a.S/é",
	}
	for _, path := range paths {
		claims := validClaims()
		claims.Methods = []string{"/a.S/M", path}
		assertRefused(t, "path "+path, "methods", claims)
	}

	others := map[string]struct {
		claim  string
		change func(*Claims)
	}{
		"no methods":        {"methods", func(c *Claims) { c.Methods = nil }},
		"seventeen methods": {"methods", func(c *Claims) { c.Methods = repeat("/a.S/M", 17) }},
		"no lifetime":       {"exp", func(c *Claims) { c.Expires = c.IssuedAt }},
		"ends before start": {"exp", func(c *Claims) { c.Expires = c.IssuedAt - 1 }},
		"unbound too long":  {"exp", func(c *Claims) { c.Expires = c.IssuedAt + 61 }},
		"bound too long": {"exp", func(c *Claims) {
			c.CertificateThumbprint, c.Expires = thumbprint(), c.IssuedAt+301
		}},
		"overflowing lifetime": {"exp", func(c *Claims) { c.IssuedAt, c.Expires = -1<<63, 1<<63-1 }},
		"wrapping lifetime":    {"exp", func(c *Claims) { c.IssuedAt, c.Expires = 1<<63-1, -1<<63+10 }},
		"short thumbprint":     {"x5t#S384", func(c *Claims) { c.CertificateThumbprint = thumbprint()[1:] }},
		"long thumbprint":      {"x5t#S384", func(c *Claims) { c.CertificateThumbprint = thumbprint() + "A" }},
		"padded thumbprint":    {"x5t#S384", func(c *Claims) { c.CertificateThumbprint = thumbprint()[:63] + "=" }},
		"broken thumbprint":    {"x5t#S384", func(c *Claims) { c.CertificateThumbprint = thumbprint()[:63] + "\n" }},
	}
	rules := map[string][]Rule{
		"no rule":              {},
		"rule with no name":    {{}},
		"second rule empty":    {{"example.name": {Equals: []string{"a"}}}, {}},
		"name with a space":    {{marker + " ": {Equals: []string{"a"}}}},
		"matcher with nothing": {{"example.name": {}}},
		"empty list":           {{"example.name": {Equals: []string{}, Prefix: []string{marker}}}},
		"empty value":          {{"example.name": {Equals: []string{marker, ""}}}},
		"empty prefix":         {{"example.name": {Prefix: []string{""}}}},
	}
	for name, only := range rules {
		others[name] = struct {
			claim  string
			change func(*Claims)
		}{"only", func(c *Claims) { c.Only = only }}
	}
	for name, other := range others {
		claims := validClaims()
		other.change(&claims)
		assertRefused(t, name, other.claim, claims)
	}
}

func assertRefused(t *testing.T, name, claim string, claims Claims) {
	t.Helper()
	err := claims.check()
	switch {
	case err == nil:
		t.Errorf("%s: accepted", name)
	case !strings.Contains(err.Error(), claim):
		t.Errorf("%s: the error does not name %s: %v", name, claim, err)
	case strings.Contains(err.Error(), marker):
		t.Errorf("%s: the error repeats a value", name)
	}
}

func repeat(value string, count int) []string {
	values := make([]string, count)
	for i := range values {
		values[i] = value
	}
	return values
}
