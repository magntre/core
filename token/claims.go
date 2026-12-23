package token

import (
	"fmt"

	"github.com/magntre/core/internal/syntax"
)

type Claims struct {
	Issuer                string
	Audience              string
	Subject               string
	Tenant                string
	Methods               []string
	IssuedAt              int64
	Expires               int64
	ID                    string
	CertificateThumbprint string
	Only                  []Rule
}

func (c Claims) check() error {
	if err := c.checkLimits(); err != nil {
		return err
	}
	return c.checkLifetime()
}

func (c Claims) checkLimits() error {
	for _, claim := range []struct{ name, value string }{
		{"iss", c.Issuer},
		{"aud", c.Audience},
		{"sub", c.Subject},
		{"tenant", c.Tenant},
		{"jti", c.ID},
	} {
		if !syntax.IsIdentity(claim.value) {
			return fmt.Errorf("token: %s must be 1 to %d ASCII characters from 0x21 to 0x7E", claim.name, syntax.MaxIdentityBytes)
		}
	}
	if len(c.Methods) == 0 || len(c.Methods) > syntax.MaxMethods {
		return fmt.Errorf("token: methods must list 1 to %d paths", syntax.MaxMethods)
	}
	for _, method := range c.Methods {
		if !syntax.IsMethodPath(method) {
			return fmt.Errorf("token: methods must hold full gRPC method paths")
		}
	}
	if c.CertificateThumbprint != "" && !syntax.IsSHA384(c.CertificateThumbprint) {
		return fmt.Errorf("token: x5t#S384 must be a base64url SHA-384")
	}
	return checkRules(c.Only)
}

func (c Claims) checkLifetime() error {
	longest := syntax.LongestLifetime(c.CertificateThumbprint != "")
	if c.Expires <= c.IssuedAt || uint64(c.Expires-c.IssuedAt) > uint64(longest) {
		return fmt.Errorf("token: exp must be 1 to %d seconds after iat", longest)
	}
	return nil
}
