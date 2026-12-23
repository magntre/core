package mint_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/token"
)

const (
	issuer = "core.example"
	get    = "/example.v1.RecordService/Get"
	put    = "/example.v1.RecordService/Put"
	list   = "/example.v1.RecordService/List"
)

var (
	certificate = []byte("certificate")
	thumbprint  = syntax.SHA384(certificate)
	now         = time.Unix(1_800_000_000, 0)
)

var testKey = sync.OnceValue(func() *mldsa.PrivateKey {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		panic(err)
	}
	return key
})

func clock() time.Time {
	return now
}

type recorder struct {
	mutex  sync.Mutex
	signed []token.Claims
	err    error
}

func (r *recorder) Sign(claims token.Claims) (token.Token, string, error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.signed = append(r.signed, claims)
	return token.Token{}, "an-id", r.err
}

func configuration(t *testing.T) *policy.Policy {
	t.Helper()
	file, err := json.Marshal(map[string]any{
		"issuer": issuer,
		"targets": []any{
			map[string]any{"name": "records", "address": "records.internal:8443", "registeredBy": "bound", "scopes": []string{"read", "write", "browse"}},
		},
		"callers": []any{
			map[string]any{"name": "bound", "certificates": []string{thumbprint}, "grants": []any{
				map[string]any{"target": "records", "tenants": []string{"tenant-a", "tenant-b"}, "scopes": []string{"read", "write"}},
				map[string]any{"target": "records", "tenants": []string{"tenant-a", "tenant-b"}, "scopes": []string{"browse"}},
			}},
			map[string]any{"name": "unbound", "secrets": []string{syntax.SHA384([]byte("secret"))}, "grants": []any{
				map[string]any{"target": "records", "tenants": []string{"tenant-a"}, "scopes": []string{"read"}},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := policy.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func identity(t *testing.T, name string) authn.Identity {
	t.Helper()
	caller, found := configuration(t).Caller(name)
	if !found {
		t.Fatalf("no caller %s", name)
	}
	if caller.UsesCertificate() {
		return authn.Identity{Caller: caller, CertificateThumbprint: thumbprint}
	}
	return authn.Identity{Caller: caller}
}

func registered(t *testing.T) *registry.Registry {
	t.Helper()
	targets := registry.New(configuration(t).Declarations())
	scopes := []registry.Scope{{Name: "read", Methods: []string{get}}, {Name: "write", Methods: []string{put}}, {Name: "browse", Methods: []string{list}}}
	if _, err := targets.Register("bound", "records", scopes, nil); err != nil {
		t.Fatal(err)
	}
	return targets
}

func minter(t *testing.T, signer mint.Signer) *mint.Minter {
	t.Helper()
	made, err := mint.New(issuer, signer, registered(t), clock)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func request() mint.Request {
	return mint.Request{Target: "records", Tenant: "tenant-a", Methods: []string{get}}
}

func TestSignsWhatWasAskedFor(t *testing.T) {
	for _, test := range []struct {
		caller     string
		thumbprint string
		lifetime   int64
	}{
		{"bound", thumbprint, 300},
		{"unbound", "", 60},
	} {
		signer := &recorder{}
		asked := request()
		asked.Methods = []string{get, get}
		minted, err := minter(t, signer).Mint(identity(t, test.caller), asked)
		if err != nil {
			t.Fatalf("%s: %v", test.caller, err)
		}
		if minted.ID != "an-id" || minted.ExpiresIn != time.Duration(test.lifetime)*time.Second {
			t.Errorf("%s: ID %q, expires in %v", test.caller, minted.ID, minted.ExpiresIn)
		}
		want := token.Claims{
			Issuer:                issuer,
			Audience:              "records",
			Subject:               test.caller,
			Tenant:                "tenant-a",
			Methods:               []string{get, get},
			IssuedAt:              1_800_000_000,
			Expires:               1_800_000_000 + test.lifetime,
			CertificateThumbprint: test.thumbprint,
		}
		if len(signer.signed) != 1 || fmt.Sprintf("%#v", signer.signed[0]) != fmt.Sprintf("%#v", want) {
			t.Errorf("%s: signed %#v", test.caller, signer.signed)
		}
	}
}

func TestRefuses(t *testing.T) {
	methods := func(count int) []string {
		return slices.Repeat([]string{get}, count)
	}
	long := strings.Repeat("a", 129)
	type change = func(*mint.Request)
	target := func(value string) change { return func(r *mint.Request) { r.Target = value } }
	tenant := func(value string) change { return func(r *mint.Request) { r.Tenant = value } }
	asking := func(values ...string) change { return func(r *mint.Request) { r.Methods = values } }
	both := func(first, second change) change { return func(r *mint.Request) { first(r); second(r) } }

	for name, test := range map[string]struct {
		change   change
		reason   mint.Reason
		position int
	}{
		"no target":                  {target(""), mint.ReasonMalformedTarget, 0},
		"a target of 129 bytes":      {target(long), mint.ReasonMalformedTarget, 0},
		"a space in the target":      {target("a b"), mint.ReasonMalformedTarget, 0},
		"no tenant":                  {tenant(""), mint.ReasonMalformedTenant, 0},
		"a tenant of 129 bytes":      {tenant(long), mint.ReasonMalformedTenant, 0},
		"DEL in the tenant":          {tenant("a\x7f"), mint.ReasonMalformedTenant, 0},
		"a tenant outside ASCII":     {tenant("é"), mint.ReasonMalformedTenant, 0},
		"no method":                  {asking(), mint.ReasonMalformedMethods, 0},
		"17 methods":                 {asking(methods(17)...), mint.ReasonMalformedMethods, 0},
		"a path without a service":   {asking("Get"), mint.ReasonMalformedMethod, 0},
		"a bad second path":          {asking(get, get+"/"), mint.ReasonMalformedMethod, 1},
		"another target":             {target("archive"), mint.ReasonTargetNotGranted, 0},
		"a target of 128 bytes":      {target(long[:128]), mint.ReasonTargetNotGranted, 0},
		"another tenant":             {tenant("tenant-b"), mint.ReasonTenantNotGranted, 0},
		"a tenant of 128 bytes":      {tenant(long[:128]), mint.ReasonTenantNotGranted, 0},
		"another method":             {asking(put), mint.ReasonMethodNotGranted, 0},
		"one method of 16":           {asking(append(methods(15), put)...), mint.ReasonMethodNotGranted, 15},
		"the target before the rest": {both(target(""), tenant("")), mint.ReasonMalformedTarget, 0},
		"the tenant before methods":  {both(tenant(""), asking()), mint.ReasonMalformedTenant, 0},
		"the count before the paths": {asking(append(methods(16), "Get")...), mint.ReasonMalformedMethods, 0},
		"the form before the grant":  {both(target("archive"), asking("Get")), mint.ReasonMalformedMethod, 0},
		"every path before a grant":  {asking(put, "Get"), mint.ReasonMalformedMethod, 1},
	} {
		t.Run(name, func(t *testing.T) {
			signer := &recorder{}
			asked := request()
			test.change(&asked)
			_, err := minter(t, signer).Mint(identity(t, "unbound"), asked)
			refusal, refused := errors.AsType[*mint.Refusal](err)
			if !refused {
				t.Fatalf("got %v", err)
			}
			if refusal.Reason != test.reason || refusal.Position != test.position {
				t.Errorf("got %s at %d, want %s at %d", refusal.Reason, refusal.Position, test.reason, test.position)
			}
			if len(signer.signed) != 0 {
				t.Error("something was signed")
			}
		})
	}
}

func TestMintsMethodsOfSeveralGrants(t *testing.T) {
	asked := request()
	asked.Methods = []string{put, get, list}

	if _, err := minter(t, &recorder{}).Mint(identity(t, "bound"), asked); err != nil {
		t.Error(err)
	}
}

func TestOnlyAGrantedCallerLearnsThatATargetHasNotRegistered(t *testing.T) {
	signer := &recorder{}
	made, err := mint.New(issuer, signer, registry.New(configuration(t).Declarations()), clock)
	if err != nil {
		t.Fatal(err)
	}
	for want, change := range map[mint.Reason]func(*mint.Request){
		mint.ReasonTargetNotRegistered: func(*mint.Request) {},
		mint.ReasonTargetNotGranted:    func(r *mint.Request) { r.Target = "archive" },
		mint.ReasonTenantNotGranted:    func(r *mint.Request) { r.Tenant = "tenant-b" },
	} {
		asked := request()
		change(&asked)
		_, err := made.Mint(identity(t, "unbound"), asked)
		if refusal, refused := errors.AsType[*mint.Refusal](err); !refused || refusal.Reason != want {
			t.Errorf("got %v, want %s", err, want)
		}
	}
	if len(signer.signed) != 0 {
		t.Error("something was signed")
	}
}

func TestARefusalHoldsNothingOfTheRequest(t *testing.T) {
	const marker = "marker-of-a-secret"
	for name, change := range map[string]func(*mint.Request){
		"target":           func(r *mint.Request) { r.Target = marker },
		"tenant":           func(r *mint.Request) { r.Tenant = marker },
		"a malformed path": func(r *mint.Request) { r.Methods = []string{marker} },
		"a path":           func(r *mint.Request) { r.Methods = []string{"/" + marker[:6] + ".S/marker"} },
	} {
		asked := request()
		change(&asked)
		_, err := minter(t, &recorder{}).Mint(identity(t, "unbound"), asked)
		if err == nil || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), "marker") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSaysWhichMethod(t *testing.T) {
	asked := request()
	asked.Methods = []string{get, put}
	_, err := minter(t, &recorder{}).Mint(identity(t, "unbound"), asked)
	if err == nil || err.Error() != "METHOD_NOT_GRANTED, methods[1]" {
		t.Errorf("got %v", err)
	}
}

func TestRefusesAnIdentityThatDoesNotFitItsCaller(t *testing.T) {
	withoutThumbprint := identity(t, "bound")
	withoutThumbprint.CertificateThumbprint = ""
	withThumbprint := identity(t, "unbound")
	withThumbprint.CertificateThumbprint = thumbprint

	for name, given := range map[string]authn.Identity{
		"no caller":                              {},
		"a certificate caller and no thumbprint": withoutThumbprint,
		"a secret caller and a thumbprint":       withThumbprint,
	} {
		signer := &recorder{}
		_, err := minter(t, signer).Mint(given, request())
		if _, refused := errors.AsType[*mint.Refusal](err); err == nil || refused {
			t.Errorf("%s: got %v", name, err)
		}
		if len(signer.signed) != 0 {
			t.Errorf("%s: something was signed", name)
		}
	}
}

func TestReportsTheSigner(t *testing.T) {
	failure := errors.New("unavailable")
	_, err := minter(t, &recorder{err: failure}).Mint(identity(t, "bound"), request())
	if _, refused := errors.AsType[*mint.Refusal](err); refused || !errors.Is(err, failure) {
		t.Errorf("a failing signer: %v", err)
	}

	_, err = minter(t, &recorder{err: token.ErrTooLarge}).Mint(identity(t, "bound"), request())
	if refusal, refused := errors.AsType[*mint.Refusal](err); !refused || refusal.Reason != mint.ReasonTokenTooLarge {
		t.Errorf("a token that is too large: %v", err)
	}
}

func TestNewRefuses(t *testing.T) {
	for name, build := range map[string]func() (*mint.Minter, error){
		"no issuer":   func() (*mint.Minter, error) { return mint.New("", &recorder{}, registered(t), clock) },
		"no signer":   func() (*mint.Minter, error) { return mint.New(issuer, nil, registered(t), clock) },
		"no registry": func() (*mint.Minter, error) { return mint.New(issuer, &recorder{}, nil, clock) },
		"no clock":    func() (*mint.Minter, error) { return mint.New(issuer, &recorder{}, registered(t), nil) },
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

type keys struct{ set *token.KeySet }

func (k keys) Current() *token.KeySet                { return k.set }
func (k keys) Refresh(context.Context) *token.KeySet { return k.set }

func keySet(t *testing.T, public crypto.PublicKey) *token.KeySet {
	t.Helper()
	encoded := syntax.EncodeBase64(public.(*mldsa.PublicKey).Bytes())
	kid := syntax.SHA384([]byte(`{"alg":"ML-DSA-87","kty":"AKP","pub":"` + encoded + `"}`))
	document, err := json.Marshal(map[string]any{"keys": []any{
		map[string]string{"alg": "ML-DSA-87", "kty": "AKP", "pub": encoded, "kid": kid},
	}})
	if err != nil {
		t.Fatal(err)
	}
	set, err := token.ParseKeySet(document, now)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestAVerifierTakesTheToken(t *testing.T) {
	signer, err := token.NewSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	made := minter(t, signer)
	set := keySet(t, testKey().Public())
	presented := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: certificate}}}}
	verify := func(audience string, connection tls.ConnectionState, value string) (token.Claims, error) {
		verifier, err := token.NewVerifier(issuer, audience, nil, keys{set}, clock)
		if err != nil {
			t.Fatal(err)
		}
		return verifier.Verify(t.Context(), token.Request{
			Authorization: []string{"Bearer " + value}, Method: get, Connection: connection,
		})
	}

	for caller, connection := range map[string]tls.ConnectionState{"bound": presented, "unbound": {}} {
		minted, err := made.Mint(identity(t, caller), request())
		if err != nil {
			t.Fatal(err)
		}
		claims, err := verify("records", connection, minted.Token.Reveal())
		if err != nil || claims.Subject != caller || claims.Tenant != "tenant-a" || claims.ID != minted.ID {
			t.Errorf("%s: %+v, %v", caller, claims, err)
		}
		if _, err := verify("archive", connection, minted.Token.Reveal()); err == nil {
			t.Errorf("%s: another target took it", caller)
		}
		if shown := fmt.Sprintf("%v %+v %#v", minted, minted, minted); strings.Contains(shown, minted.Token.Reveal()[:32]) {
			t.Errorf("%s: formatting shows the token", caller)
		}
	}
}

func TestMintsForSeveralCallersAtOnce(t *testing.T) {
	signer := &recorder{}
	made := minter(t, signer)
	caller := identity(t, "bound")
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if _, err := made.Mint(caller, request()); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if len(signer.signed) != 8 {
		t.Errorf("signed %d", len(signer.signed))
	}
}
