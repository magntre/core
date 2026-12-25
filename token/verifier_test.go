package token

import (
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/internal/tokencases"
)

const (
	testNow      = 1_800_000_000
	testIssuer   = "core"
	testAudience = "target"
	testMethod   = "/example.v1.Service/Method"

	otherMethod = "/example.v1.Service/Other"
)

var (
	certificate = testCertificate("caller")
	authority   = testCertificate("authority")

	otherCertificate = testCertificate("other")

	testDimensions = Dimensions{"example.name": {testMethod}, "example.kind": {testMethod}}
)

func testCertificate(name string) []byte {
	file, err := os.ReadFile("testdata/" + name + "-certificate.b64url")
	if err != nil {
		panic(err)
	}
	der, ok := syntax.DecodeBase64(strings.TrimSpace(string(file)))
	if !ok {
		panic("token: the test certificate is not base64url")
	}
	return der
}

type source struct {
	current   *KeySet
	refreshed *KeySet
	refreshes int
}

func (s *source) Current() *KeySet {
	return s.current
}

func (s *source) Refresh(context.Context) *KeySet {
	s.refreshes++
	if s.refreshed != nil {
		return s.refreshed
	}
	return s.current
}

func keySetDocuments(t testing.TB) map[string]any {
	t.Helper()
	good := jwk(testKey().PublicKey())
	changed := func(name string, value any) map[string]any {
		key := maps.Clone(good)
		key[name] = value
		return key
	}
	short := changed("pub", "AAAA")
	short["kid"] = thumbprintOf([]byte(`{"alg":"ML-DSA-87","kty":"AKP","pub":"AAAA"}`))
	pub := syntax.EncodeBase64(testKey().PublicKey().Bytes())
	set := func(keys ...map[string]any) any {
		return map[string]any{"keys": keys}
	}
	return map[string]any{
		"default":                        set(good),
		"none":                           nil,
		"empty":                          set(),
		"wrong kid":                      set(changed("kid", "other")),
		"private member":                 set(changed("priv", "AAAA")),
		"private member of another type": set(good, map[string]any{"kty": "EC", "priv": "AAAA"}),
		"another type":                   set(changed("kty", "EC")),
		"another algorithm":              set(changed("alg", "ML-DSA-65")),
		"short pub":                      set(short),
		"line break in pub":              set(changed("pub", pub[:4]+"\n"+pub[4:])),
		"other keys beside it": set(
			changed("kty", "EC"), changed("alg", "ML-DSA-65"), changed("pub", "AAAA"), changed("pub", "!"),
			changed("kid", "other"), map[string]any{"use": "sig"}, good,
		),
	}
}

func keySetTexts(t testing.TB) map[string]string {
	t.Helper()
	keys := `{"keys":[` + jsonOf(t, jwk(testKey().PublicKey())) + `]`
	return map[string]string{
		"unknown member":           keys + `,"other":1}`,
		"surrogate pair":           keys + `,"other":"\ud83d\ude00"}`,
		"repeated name":            keys + `,"other":{"a":1,"a":2}}`,
		"repeated name under keys": keys + `,"keys":[]}`,
		"lone surrogate":           keys + `,"other":"\ud800"}`,
		"byte order mark":          "\ufeff" + keys + `}`,

		"repeated name in an ignored key":  keys[:len(keys)-1] + `,{"kty":"EC","kty":"EC"}]}`,
		"lone surrogate in an ignored key": keys[:len(keys)-1] + `,{"kty":"EC","\udc00":1}]}`,
	}
}

func keysOf(t testing.TB, a *tokencases.Attempt) *KeySet {
	t.Helper()
	text, known := keySetTexts(t)[a.KeySet]
	if !known {
		document, named := keySetDocuments(t)[a.KeySet]
		if !named {
			t.Fatalf("no key set is named %q", a.KeySet)
		}
		text = jsonOf(t, document)
	}
	set, err := ParseKeySet([]byte(text), time.Unix(testNow, 0).Add(-a.KeySetAge))
	if err != nil {
		return nil
	}
	return set
}

func jsonOf(t testing.TB, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func jwk(public *mldsa.PublicKey) map[string]any {
	return map[string]any{"kty": "AKP", "alg": "ML-DSA-87", "pub": syntax.EncodeBase64(public.Bytes()), "kid": KeyID(public)}
}

func keySet(t testing.TB, fetched time.Time, keys ...map[string]any) *KeySet {
	t.Helper()
	set, err := ParseKeySet([]byte(jsonOf(t, map[string]any{"keys": keys})), fetched)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func thumbprintOf(der []byte) string {
	digest := sha512.Sum384(der)
	return syntax.EncodeBase64(digest[:])
}

func verified(der []byte) tls.ConnectionState {
	return tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: der}, {Raw: authority}}}}
}

func setup() tokencases.Setup {
	return tokencases.Setup{
		Now: testNow, Issuer: testIssuer, Audience: testAudience, Tenant: "tenant-1",
		Method: testMethod, OtherMethod: otherMethod, Key: testKey(), KeyID: KeyID(testKey().PublicKey()),
		Certificate: certificate, OtherCertificate: otherCertificate, Authority: authority,
	}
}

func requestOf(a *tokencases.Attempt) Request {
	made := a.Request()
	return Request{Authorization: made.Authorization, Method: made.Method, Connection: made.Connection}
}

func newVerifier(t testing.TB, keys KeySource, now time.Time) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(testIssuer, testAudience, testDimensions, keys, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func permitted(claims Claims, err error, object map[string]string) error {
	if err != nil || object == nil {
		return err
	}
	return claims.Permit(object)
}

func reasonOf(t testing.TB, err error) Reason {
	t.Helper()
	if err == nil {
		return ""
	}
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("not a refusal: %v", err)
	}
	return refusal.Reason
}

func TestVerify(t *testing.T) {
	cases := tokencases.Table(setup())
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		c := cases[name]
		a := setup().Attempt(c)
		claims, err := newVerifier(t, &source{current: keysOf(t, a)}, time.Unix(testNow, 0)).Verify(t.Context(), requestOf(a))
		if got := reasonOf(t, permitted(claims, err, a.Object)); got != Reason(c.Want) {
			t.Errorf("%s: got %q, want %q", name, got, c.Want)
		}
		tenant := ""
		if err == nil {
			tenant, _ = a.Claims["tenant"].(string)
		}
		if claims.Tenant != tenant {
			t.Errorf("%s: claims %+v", name, claims)
		}
	}
}

func TestVerifyAcceptsWhatTheSignerMakes(t *testing.T) {
	claims := signingClaims()
	claims.CertificateThumbprint = thumbprintOf(certificate)
	token, id, err := newSigner(t, testKey()).Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	keys := keySet(t, time.Unix(claims.IssuedAt, 0), jwk(testKey().PublicKey()))
	verifier, err := NewVerifier(claims.Issuer, claims.Audience, nil, &source{current: keys}, func() time.Time {
		return time.Unix(claims.IssuedAt, 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(t.Context(), Request{
		Authorization: []string{"Bearer " + token.Reveal()},
		Method:        claims.Methods[0],
		Connection:    verified(certificate),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims.ID = id
	if jsonOf(t, got) != jsonOf(t, claims) {
		t.Errorf("got %+v", got)
	}
}

func TestVerifyReturnsTheRulesTheSignerWasGiven(t *testing.T) {
	claims := signingClaims()
	claims.Only = []Rule{
		{"example.name": {Equals: []string{"b"}, Prefix: []string{"a."}}},
		{"example.name": {Equals: []string{"c"}}, "example.kind": {Equals: []string{"x"}}},
	}
	token, id, err := newSigner(t, testKey()).Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(claims.IssuedAt, 0)
	enforced := Dimensions{"example.name": claims.Methods, "example.kind": claims.Methods}
	keys := &source{current: keySet(t, now, jwk(testKey().PublicKey()))}
	verifier, err := NewVerifier(claims.Issuer, claims.Audience, enforced, keys, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(t.Context(), Request{
		Authorization: []string{"Bearer " + token.Reveal()},
		Method:        claims.Methods[0],
	})
	if err != nil {
		t.Fatal(err)
	}
	claims.ID = id
	if !reflect.DeepEqual(got, claims) {
		t.Errorf("got %+v", got)
	}
}

func TestVerifyRefreshesOnceForAnUnknownKey(t *testing.T) {
	a := setup().Attempt(tokencases.Table(setup())["accepted"])
	now := time.Unix(testNow, 0)
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	old := keySet(t, now, jwk(other.PublicKey()))
	cases := map[string]struct {
		refreshed *KeySet
		want      Reason
	}{
		"the key arrives":      {keysOf(t, a), ""},
		"still unknown":        {old, ReasonUnknownKey},
		"nothing new":          {nil, ReasonUnknownKey},
		"the new set is stale": {keySet(t, now.Add(-time.Hour), jwk(testKey().PublicKey())), ReasonUnknownKey},
	}
	request := requestOf(a)
	for name, c := range cases {
		keys := &source{current: old, refreshed: c.refreshed}
		_, err := newVerifier(t, keys, now).Verify(t.Context(), request)
		if got := reasonOf(t, err); got != c.want {
			t.Errorf("%s: got %q", name, got)
		}
		if keys.refreshes != 1 {
			t.Errorf("%s: %d refreshes", name, keys.refreshes)
		}
	}
	keys := &source{current: keysOf(t, a)}
	if _, err := newVerifier(t, keys, now).Verify(t.Context(), request); err != nil || keys.refreshes != 0 {
		t.Errorf("a known key: %v, %d refreshes", err, keys.refreshes)
	}
}

func TestRefusalHoldsOnlyWhatMayBeLogged(t *testing.T) {
	cases := tokencases.Table(setup())
	want := map[string]Refusal{
		"unknown kid":             {Reason: ReasonUnknownKey},
		"signature of other text": {Reason: ReasonBadSignature},
		"wrong audience":          {Reason: ReasonWrongAudience, Subject: "caller", ID: "identifier"},
		"expired": {
			Reason: ReasonExpired, Subject: "caller", ID: "identifier",
			IssuedAt: testNow - 91, Expires: testNow - 31,
		},
		"no sub": {Reason: ReasonMalformed, ID: "identifier"},
		"method that does not enforce": {
			Reason: ReasonRestrictionNotEnforced, Subject: "caller", ID: "identifier", Dimensions: []string{"example.name"},
		},
		"half of each rule": {
			Reason: ReasonRestricted, Subject: "caller", ID: "identifier", Dimensions: []string{"example.kind", "example.name"},
		},
	}
	for name, expected := range want {
		a := setup().Attempt(tokencases.Table(setup())["accepted"])
		cases[name].Change(a)
		request := requestOf(a)
		claims, err := newVerifier(t, &source{current: keysOf(t, a)}, time.Unix(testNow, 0)).Verify(t.Context(), request)
		err = permitted(claims, err, a.Object)
		var refusal *Refusal
		if !errors.As(err, &refusal) || !reflect.DeepEqual(*refusal, expected) {
			t.Errorf("%s: %+v", name, refusal)
			continue
		}
		if err.Error() != string(expected.Reason) {
			t.Errorf("%s: %q", name, err)
		}
		assertHidden(t, refusal, strings.Split(strings.TrimPrefix(request.Authorization[0], "Bearer "), ".")...)
	}
}

func TestNewVerifierRefusesMissingParts(t *testing.T) {
	clock := func() time.Time { return time.Unix(testNow, 0) }
	build := func(issuer, audience string, enforced Dimensions, keys KeySource, now func() time.Time) func() (*Verifier, error) {
		return func() (*Verifier, error) { return NewVerifier(issuer, audience, enforced, keys, now) }
	}
	for name, build := range map[string]func() (*Verifier, error){
		"no issuer":           build("", testAudience, nil, &source{}, clock),
		"no audience":         build(testIssuer, "", nil, &source{}, clock),
		"no keys":             build(testIssuer, testAudience, nil, nil, clock),
		"no clock":            build(testIssuer, testAudience, nil, &source{}, nil),
		"malformed dimension": build(testIssuer, testAudience, Dimensions{"a b": {testMethod}}, &source{}, clock),
		"malformed method":    build(testIssuer, testAudience, Dimensions{"example.name": {"Method"}}, &source{}, clock),
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerifierKeepsItsOwnCopyOfTheDeclaration(t *testing.T) {
	a := setup().Attempt(tokencases.Table(setup())["accepted"])
	a.Header["typ"] = "magntre-restricted+jwt"
	a.Claims["only"] = []any{map[string]any{"example.name": map[string]any{"equals": []string{"a"}}}}
	declared := Dimensions{"example.name": {testMethod}}
	now := time.Unix(testNow, 0)
	verifier, err := NewVerifier(testIssuer, testAudience, declared, &source{current: keysOf(t, a)}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	declared["example.name"][0] = otherMethod
	delete(declared, "example.name")

	if _, err := verifier.Verify(t.Context(), requestOf(a)); err != nil {
		t.Error(err)
	}
}

func TestReasonsMatchTheSpecification(t *testing.T) {
	spec, err := os.ReadFile("../docs/spec/token.md")
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, row := range regexp.MustCompile("(?m)^\\| .* \\| `([A-Z_]+)` \\|$").FindAllStringSubmatch(string(spec), -1) {
		listed = append(listed, row[1])
	}
	var tested []string
	for _, c := range tokencases.Table(setup()) {
		if c.Want != "" {
			tested = append(tested, c.Want)
		}
	}
	slices.Sort(listed)
	slices.Sort(tested)
	if listed, tested = slices.Compact(listed), slices.Compact(tested); !slices.Equal(listed, tested) {
		t.Errorf("the specification lists %v, the cases cover %v", listed, tested)
	}
}

func FuzzVerify(f *testing.F) {
	table := tokencases.Table(setup())
	a := setup().Attempt(table["accepted"])
	f.Add(requestOf(a).Authorization[0])
	f.Add("Bearer e30.e30.")
	f.Add(requestOf(setup().Attempt(table["restricted by prefix"])).Authorization[0])
	f.Add("Bearer ..")
	verifier := newVerifier(f, &source{current: keysOf(f, a)}, time.Unix(testNow, 0))
	f.Fuzz(func(t *testing.T, authorization string) {
		request := Request{Authorization: []string{authorization}, Method: testMethod}
		if _, err := verifier.Verify(t.Context(), request); err != nil {
			reasonOf(t, err)
		}
	})
}
