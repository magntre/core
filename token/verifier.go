package token

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/magntre/core/internal/syntax"
)

const (
	bearerPrefix     = "Bearer "
	clockSkewSeconds = 30
)

type KeySource interface {
	Current() *KeySet
	Refresh(ctx context.Context) *KeySet
}

type Request struct {
	Authorization []string
	Method        string
	Connection    tls.ConnectionState
}

type Verifier struct {
	issuer   string
	audience string
	keys     KeySource
	now      func() time.Time
}

type compactToken struct {
	header    []byte
	body      []byte
	signature []byte
	signed    []byte
}

func NewVerifier(issuer, audience string, keys KeySource, now func() time.Time) (*Verifier, error) {
	if !syntax.IsIdentity(issuer) || !syntax.IsIdentity(audience) {
		return nil, errors.New("token: the issuer and the audience must be names a token can hold")
	}
	if keys == nil || now == nil {
		return nil, errors.New("token: a verifier needs a key source and a clock")
	}
	return &Verifier{issuer: issuer, audience: audience, keys: keys, now: now}, nil
}

func (v *Verifier) Verify(ctx context.Context, request Request) (Claims, error) {
	keys := v.keys.Current()
	if !keys.usable(v.now()) {
		return Claims{}, refuse(ReasonKeySetUnavailable)
	}
	if len(request.Authorization) == 0 {
		return Claims{}, refuse(ReasonMissingToken)
	}
	compact, ok := split(request.Authorization)
	if !ok {
		return Claims{}, refuse(ReasonMalformed)
	}
	kid, ok := headerKeyID(compact.header)
	if !ok {
		return Claims{}, refuse(ReasonMalformed)
	}
	key := v.find(ctx, keys, kid)
	if key == nil {
		return Claims{}, refuse(ReasonUnknownKey)
	}
	if mldsa.Verify(key, compact.signed, compact.signature, nil) != nil {
		return Claims{}, refuse(ReasonBadSignature)
	}
	return v.checkClaims(compact.body, request)
}

func (v *Verifier) find(ctx context.Context, keys *KeySet, kid string) *mldsa.PublicKey {
	if key := keys.keys[kid]; key != nil {
		return key
	}
	refreshed := v.keys.Refresh(ctx)
	if !refreshed.usable(v.now()) {
		return nil
	}
	return refreshed.keys[kid]
}

func (v *Verifier) checkClaims(body []byte, request Request) (Claims, error) {
	var wire payload
	if json.Unmarshal(body, &wire) != nil {
		return Claims{}, refuse(ReasonMalformed)
	}
	claims, complete := wire.claims()
	now := v.now().Unix()
	var reason Reason
	switch {
	case !complete || claims.checkLimits() != nil:
		reason = ReasonMalformed
	case claims.checkLifetime() != nil:
		reason = ReasonBadLifetime
	case now-clockSkewSeconds > claims.Expires:
		reason = ReasonExpired
	case claims.IssuedAt > now+clockSkewSeconds:
		reason = ReasonNotYetValid
	case claims.Issuer != v.issuer:
		reason = ReasonWrongIssuer
	case claims.Audience != v.audience:
		reason = ReasonWrongAudience
	case claims.CertificateThumbprint != "" && claims.CertificateThumbprint != verifiedThumbprint(request.Connection):
		reason = ReasonBindingMismatch
	case !slices.Contains(claims.Methods, request.Method):
		reason = ReasonMethodNotListed
	default:
		return claims, nil
	}
	return Claims{}, refuseSigned(reason, claims)
}

func split(authorization []string) (compactToken, bool) {
	if len(authorization) != 1 {
		return compactToken{}, false
	}
	value, bearer := strings.CutPrefix(authorization[0], bearerPrefix)
	if !bearer || len(value) > maxTokenBytes {
		return compactToken{}, false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return compactToken{}, false
	}
	var decoded [3][]byte
	for i, part := range parts {
		var ok bool
		if decoded[i], ok = syntax.DecodeBase64(part); !ok {
			return compactToken{}, false
		}
	}
	signed := value[:len(parts[0])+1+len(parts[1])]
	return compactToken{header: decoded[0], body: decoded[1], signature: decoded[2], signed: []byte(signed)}, true
}

func headerKeyID(encoded []byte) (string, bool) {
	var h header
	if json.Unmarshal(encoded, &h, json.RejectUnknownMembers(true)) != nil {
		return "", false
	}
	return h.KeyID, h.Algorithm == algorithm && h.Type == tokenType && h.KeyID != ""
}

func verifiedThumbprint(connection tls.ConnectionState) string {
	chains := connection.VerifiedChains
	if len(chains) == 0 || len(chains[0]) == 0 {
		return ""
	}
	return syntax.SHA384(chains[0][0].Raw)
}
