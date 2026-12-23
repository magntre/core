package token

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
)

type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type payload struct {
	Issuer       string         `json:"iss"`
	Audience     string         `json:"aud"`
	Subject      string         `json:"sub"`
	Tenant       string         `json:"tenant"`
	Methods      []string       `json:"methods"`
	IssuedAt     *int64         `json:"iat"`
	Expires      *int64         `json:"exp"`
	ID           string         `json:"jti"`
	Confirmation jsontext.Value `json:"cnf,omitzero"`
	Only         jsontext.Value `json:"only,omitzero"`
}

type confirmation struct {
	CertificateThumbprint string `json:"x5t#S384"`
}

func payloadOf(c Claims) (payload, error) {
	p := payload{
		Issuer:   c.Issuer,
		Audience: c.Audience,
		Subject:  c.Subject,
		Tenant:   c.Tenant,
		Methods:  c.Methods,
		IssuedAt: &c.IssuedAt,
		Expires:  &c.Expires,
		ID:       c.ID,
	}
	if c.CertificateThumbprint != "" {
		encoded, err := json.Marshal(confirmation{CertificateThumbprint: c.CertificateThumbprint})
		if err != nil {
			return payload{}, fmt.Errorf("token: encoding: %w", err)
		}
		p.Confirmation = encoded
	}
	if c.Only != nil {
		encoded, err := json.Marshal(c.Only)
		if err != nil {
			return payload{}, fmt.Errorf("token: encoding: %w", err)
		}
		p.Only = encoded
	}
	return p, nil
}

func (p payload) claims() (Claims, bool) {
	c := Claims{
		Issuer:   p.Issuer,
		Audience: p.Audience,
		Subject:  p.Subject,
		Tenant:   p.Tenant,
		Methods:  p.Methods,
		ID:       p.ID,
	}
	if p.IssuedAt == nil || p.Expires == nil {
		return c, false
	}
	c.IssuedAt, c.Expires = *p.IssuedAt, *p.Expires
	bound := p.confirm(&c)
	restricted := p.restrict(&c)
	return c, bound && restricted
}

func (p payload) confirm(c *Claims) bool {
	if p.Confirmation == nil {
		return true
	}
	var bound confirmation
	if p.Confirmation.Kind() != jsontext.KindBeginObject ||
		json.Unmarshal(p.Confirmation, &bound, json.RejectUnknownMembers(true)) != nil ||
		bound.CertificateThumbprint == "" {
		return false
	}
	c.CertificateThumbprint = bound.CertificateThumbprint
	return true
}

func (p payload) restrict(c *Claims) bool {
	if p.Only == nil {
		return true
	}
	rules, ok := parseRules(p.Only)
	c.Only = rules
	return ok
}
