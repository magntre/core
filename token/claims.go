package token

import (
	"crypto/sha512"
	"fmt"
	"regexp"
)

const (
	maxIdentityBytes  = 128
	maxMethods        = 16
	maxBoundSeconds   = 300
	maxUnboundSeconds = 60
	methodPathPattern = `^/([A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*/[A-Za-z_][A-Za-z0-9_]*$`
	firstIdentityByte = 0x21
	lastIdentityByte  = 0x7E
	thumbprintChars   = sha512.Size384 * 4 / 3
)

var methodPath = regexp.MustCompile(methodPathPattern)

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
		if !isIdentity(claim.value) {
			return fmt.Errorf("token: %s must be 1 to %d ASCII characters from 0x21 to 0x7E", claim.name, maxIdentityBytes)
		}
	}
	if len(c.Methods) == 0 || len(c.Methods) > maxMethods {
		return fmt.Errorf("token: methods must list 1 to %d paths", maxMethods)
	}
	for _, method := range c.Methods {
		if !methodPath.MatchString(method) {
			return fmt.Errorf("token: methods must hold full gRPC method paths")
		}
	}
	if c.CertificateThumbprint != "" && !isThumbprint(c.CertificateThumbprint) {
		return fmt.Errorf("token: x5t#S384 must be a base64url SHA-384")
	}
	return nil
}

func (c Claims) checkLifetime() error {
	longest := int64(maxUnboundSeconds)
	if c.CertificateThumbprint != "" {
		longest = maxBoundSeconds
	}
	if c.Expires <= c.IssuedAt || uint64(c.Expires-c.IssuedAt) > uint64(longest) {
		return fmt.Errorf("token: exp must be 1 to %d seconds after iat", longest)
	}
	return nil
}

func isIdentity(value string) bool {
	if len(value) == 0 || len(value) > maxIdentityBytes {
		return false
	}
	for i := range len(value) {
		if value[i] < firstIdentityByte || value[i] > lastIdentityByte {
			return false
		}
	}
	return true
}

func isThumbprint(value string) bool {
	if len(value) != thumbprintChars {
		return false
	}
	digest, ok := decodeBase64(value)
	return ok && len(digest) == sha512.Size384
}
