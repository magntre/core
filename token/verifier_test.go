package token

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magntre/core/internal/syntax"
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

type attempt struct {
	header        map[string]any
	claims        map[string]any
	rawHeader     string
	rawClaims     string
	signature     func([]byte) []byte
	edit          func(string) string
	authorization []string
	form          string
	connection    tls.ConnectionState
	method        string
	keySet        string
	keySetAge     time.Duration
	object        map[string]string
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

func (a *attempt) keys(t testing.TB) *KeySet {
	t.Helper()
	text, known := keySetTexts(t)[a.keySet]
	if !known {
		document, named := keySetDocuments(t)[a.keySet]
		if !named {
			t.Fatalf("no key set is named %q", a.keySet)
		}
		text = jsonOf(t, document)
	}
	set, err := ParseKeySet([]byte(text), time.Unix(testNow, 0).Add(-a.keySetAge))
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

func sign(t testing.TB, message []byte) []byte {
	t.Helper()
	signature, err := testKey().Sign(nil, message, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func newAttempt(t testing.TB) *attempt {
	return &attempt{
		header: map[string]any{"alg": "ML-DSA-87", "kid": KeyID(testKey().PublicKey()), "typ": "magntre+jwt"},
		claims: map[string]any{
			"iss": testIssuer, "aud": testAudience, "sub": "caller", "tenant": "tenant-1",
			"methods": []string{testMethod}, "iat": testNow, "exp": testNow + 60, "jti": "identifier",
		},
		method: testMethod,
		keySet: "default",
		form:   "Bearer %s",
	}
}

func (a *attempt) request(t testing.TB) Request {
	t.Helper()
	head, body := a.rawHeader, a.rawClaims
	if head == "" {
		head = jsonOf(t, a.header)
	}
	if body == "" {
		body = jsonOf(t, a.claims)
	}
	input := syntax.EncodeBase64([]byte(head)) + "." + syntax.EncodeBase64([]byte(body))
	signature := func(message []byte) []byte { return sign(t, message) }
	if a.signature != nil {
		signature = a.signature
	}
	compact := input + "." + syntax.EncodeBase64(signature([]byte(input)))
	if a.edit != nil {
		compact = a.edit(compact)
	}
	authorization := []string{fmt.Sprintf(a.form, compact)}
	if a.authorization != nil {
		authorization = a.authorization
	}
	return Request{Authorization: authorization, Method: a.method, Connection: a.connection}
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

func restrictedTo(rules ...any) func(*attempt) {
	return all(headerMember("typ", "magntre-restricted+jwt"), claim("only", rules))
}

func asking(object map[string]string) func(*attempt) {
	return func(a *attempt) { a.object = object }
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

func claim(name string, value any) func(*attempt) {
	return func(a *attempt) { a.claims[name] = value }
}

func without(name string) func(*attempt) {
	return func(a *attempt) { delete(a.claims, name) }
}

func headerMember(name string, value any) func(*attempt) {
	return func(a *attempt) { a.header[name] = value }
}

func edited(edit func(string) string) func(*attempt) {
	return func(a *attempt) { a.edit = edit }
}

func authorization(values ...string) func(*attempt) {
	return func(a *attempt) { a.authorization = values }
}

func bound(a *attempt) {
	a.claims["cnf"] = map[string]any{"x5t#S384": thumbprintOf(certificate)}
	a.connection = verified(certificate)
}

func all(changes ...func(*attempt)) func(*attempt) {
	return func(a *attempt) {
		for _, change := range changes {
			change(a)
		}
	}
}

func rawClaims(t testing.TB, extra string) func(*attempt) {
	return func(a *attempt) { a.rawClaims = strings.TrimSuffix(jsonOf(t, a.claims), "}") + "," + extra + "}" }
}

func sizedTo(t testing.TB, size int) func(*attempt) {
	return func(a *attempt) {
		a.claims["pad"] = ""
		fixed := len(syntax.EncodeBase64([]byte(jsonOf(t, a.header)))) + 2 + len(syntax.EncodeBase64(make([]byte, mldsa.MLDSA87SignatureSize)))
		for length := 0; ; length++ {
			a.claims["pad"] = strings.Repeat("p", length)
			total := fixed + len(syntax.EncodeBase64([]byte(jsonOf(t, a.claims))))
			if total == size {
				return
			}
			if total > size {
				t.Fatalf("no token has %d bytes", size)
			}
		}
	}
}

func form(value string) func(*attempt) {
	return func(a *attempt) { a.form = value }
}

func verifierCases(t testing.TB) map[string]struct {
	change func(*attempt)
	want   Reason
} {
	part := func(index int, change func(string) string) func(*attempt) {
		return edited(func(compact string) string {
			parts := strings.Split(compact, ".")
			parts[index] = change(parts[index])
			return strings.Join(parts, ".")
		})
	}
	trailingBits := func(value string) string {
		return value[:len(value)-1] + string(value[len(value)-1]+1)
	}
	bytesOf := func(change func([]byte) []byte) func(string) string {
		return func(value string) string {
			decoded, ok := syntax.DecodeBase64(value)
			if !ok {
				t.Fatal("the part is not base64url")
			}
			return syntax.EncodeBase64(change(decoded))
		}
	}
	flippedBit := bytesOf(func(signature []byte) []byte {
		signature[0] ^= 1
		return signature
	})
	otherTenant := bytesOf(func(claims []byte) []byte {
		return bytes.Replace(claims, []byte("tenant-1"), []byte("tenant-2"), 1)
	})
	otherSignature := func(a *attempt) {
		a.signature = func([]byte) []byte { return sign(t, []byte("another message")) }
	}
	keys := func(name string) func(*attempt) {
		return func(a *attempt) { a.keySet = name }
	}
	aged := func(age time.Duration) func(*attempt) {
		return func(a *attempt) { a.keySetAge = age }
	}
	signedWithContext := func(a *attempt) {
		a.signature = func(message []byte) []byte {
			signature, err := testKey().Sign(nil, message, &mldsa.Options{Context: "magntre"})
			if err != nil {
				t.Fatal(err)
			}
			return signature
		}
	}
	noKeys := keys("none")
	called := func(path string) func(*attempt) {
		return all(claim("methods", []string{path}), func(a *attempt) { a.method = path })
	}
	listed := func(path string) func(*attempt) {
		return claim("methods", []string{testMethod, path})
	}
	unknownKey := headerMember("kid", "unknown")
	expired := all(claim("iat", testNow-91), claim("exp", testNow-31))
	early := all(claim("iat", testNow+31), claim("exp", testNow+91))
	wrongIssuer := claim("iss", "other")
	wrongAudience := claim("aud", "other")
	unpresented := all(bound, func(a *attempt) { a.connection = tls.ConnectionState{} })
	unlisted := func(a *attempt) { a.method = otherMethod }
	cnf := func(value any) func(*attempt) { return all(bound, claim("cnf", value)) }

	cases := map[string]struct {
		change func(*attempt)
		want   Reason
	}{
		"accepted":                            {func(*attempt) {}, ""},
		"accepted bound":                      {bound, ""},
		"longest bound lifetime":              {all(bound, claim("exp", testNow+300)), ""},
		"certificate without cnf":             {func(a *attempt) { a.connection = verified(certificate) }, ""},
		"unknown claim":                       {claim("extra", []any{1}), ""},
		"unknown null claim":                  {claim("extra", nil), ""},
		"expired within allowance":            {all(claim("iat", testNow-90), claim("exp", testNow-30)), ""},
		"early within allowance":              {all(claim("iat", testNow+30), claim("exp", testNow+90)), ""},
		"8192 bytes":                          {sizedTo(t, 8192), ""},
		"key set 10 minutes old":              {aged(10 * time.Minute), ""},
		"other keys beside it":                {keys("other keys beside it"), ""},
		"sixteen methods":                     {claim("methods", slices.Repeat([]string{testMethod}, 16)), ""},
		"shortest tenant":                     {claim("tenant", "!"), ""},
		"tenant with a control character":     {claim("tenant", "tenant\t1"), ReasonMalformed},
		"expiry with a fraction":              {all(without("exp"), rawClaims(t, `"exp":1800000060.0`)), ReasonMalformed},
		"underscores in a method":             {called("/_a.b_2.S_/_m1"), ""},
		"header not in UTF-8":                 {func(a *attempt) { a.rawHeader = strings.Replace(jsonOf(t, a.header), "magntre+jwt", "\xff", 1) }, ReasonMalformed},
		"methods as one string":               {claim("methods", testMethod), ReasonMalformed},
		"method with an empty name":           {listed("/a.S/"), ReasonMalformed},
		"method with a hyphen":                {listed("/a-b.S/M"), ReasonMalformed},
		"thumbprint in the standard alphabet": {cnf(map[string]any{"x5t#S384": "+" + thumbprintOf(certificate)[1:]}), ReasonMalformed},
		"shortest sub":                        {claim("sub", "!"), ""},
		"longest sub":                         {claim("sub", strings.Repeat("~", 128)), ""},
		"shortest jti":                        {claim("jti", "!"), ""},
		"longest jti":                         {claim("jti", strings.Repeat("~", 128)), ""},
		"longest tenant":                      {claim("tenant", strings.Repeat("~", 128)), ""},
		"shortest lifetime":                   {claim("exp", testNow+1), ""},
		"method without a package":            {called("/Service/Method"), ""},
		"no key set":                          {noKeys, ReasonKeySetUnavailable},
		"empty key set":                       {keys("empty"), ReasonKeySetUnavailable},
		"stale key set":                       {aged(10*time.Minute + time.Second), ReasonKeySetUnavailable},
		"only a key with a wrong kid":         {keys("wrong kid"), ReasonKeySetUnavailable},
		"private member":                      {keys("private member"), ReasonKeySetUnavailable},
		"private member of another type":      {keys("private member of another type"), ReasonKeySetUnavailable},
		"only a key of another type":          {keys("another type"), ReasonKeySetUnavailable},
		"only a key of another algorithm":     {keys("another algorithm"), ReasonKeySetUnavailable},
		"only a key with a short pub":         {keys("short pub"), ReasonKeySetUnavailable},
		"only a key with a line break in pub": {keys("line break in pub"), ReasonKeySetUnavailable},
		"signature with a context":            {signedWithContext, ReasonBadSignature},
		"tenant with a delete character":      {claim("tenant", "tenant\x7f"), ReasonMalformed},
		"tenant outside ASCII":                {claim("tenant", "tenant-é"), ReasonMalformed},
		"method without a slash first":        {listed("a.S/M"), ReasonMalformed},
		"method without a service":            {listed("/M"), ReasonMalformed},
		"empty package part":                  {listed("/a..S/M"), ReasonMalformed},
		"method with a slash last":            {listed("/a.S/M/"), ReasonMalformed},
		"long thumbprint":                     {cnf(map[string]any{"x5t#S384": thumbprintOf(certificate) + "A"}), ReasonMalformed},
		"thumbprint with padding":             {cnf(map[string]any{"x5t#S384": thumbprintOf(certificate)[:63] + "="}), ReasonMalformed},
		"ends before it starts":               {claim("exp", testNow-1), ReasonBadLifetime},
		"no authorization":                    {authorization([]string{}...), ReasonMissingToken},
		"two entries":                         {authorization("Bearer a.b.c", "Bearer a.b.c"), ReasonMalformed},
		"lowercase bearer":                    {form("bearer %s"), ReasonMalformed},
		"two spaces after Bearer":             {form("Bearer  %s"), ReasonMalformed},
		"no Bearer":                           {form("%s"), ReasonMalformed},
		"space after the token":               {form("Bearer %s "), ReasonMalformed},
		"time with a fraction":                {all(without("iat"), rawClaims(t, `"iat":1800000000.0`)), ReasonMalformed},
		"time with an exponent":               {all(without("iat"), rawClaims(t, `"iat":1.8e9`)), ReasonMalformed},
		"claims not in UTF-8":                 {rawClaims(t, "\"extra\":\"\xff\""), ReasonMalformed},
		"lone surrogate in an unknown claim":  {rawClaims(t, `"extra":"\ud800"`), ReasonMalformed},
		"lone surrogate in the subject": {func(a *attempt) {
			a.rawClaims = strings.Replace(jsonOf(t, a.claims), `"sub":"`, `"sub":"\ud800`, 1)
		}, ReasonMalformed},
		"surrogate written as bytes":           {rawClaims(t, "\"extra\":\"\xed\xa0\x80\""), ReasonMalformed},
		"lone surrogate in a claim name":       {rawClaims(t, `"\udc00":1`), ReasonMalformed},
		"surrogate pair in an unknown claim":   {rawClaims(t, `"extra":"\ud83d\ude00"`), ""},
		"unknown claim with a huge number":     {rawClaims(t, `"extra":1e999`), ""},
		"byte order mark before the header":    {func(a *attempt) { a.rawHeader = "\ufeff" + jsonOf(t, a.header) }, ReasonMalformed},
		"byte order mark before the claims":    {func(a *attempt) { a.rawClaims = "\ufeff" + jsonOf(t, a.claims) }, ReasonMalformed},
		"expiry past the integer range":        {all(without("exp"), rawClaims(t, `"exp":9223372036854775808`)), ReasonMalformed},
		"time before the integer range":        {all(without("iat"), rawClaims(t, `"iat":-9223372036854775809`)), ReasonMalformed},
		"largest times":                        {all(claim("iat", int64(math.MaxInt64-60)), claim("exp", int64(math.MaxInt64))), ReasonNotYetValid},
		"smallest times":                       {all(claim("iat", int64(math.MinInt64)), claim("exp", int64(math.MinInt64+60))), ReasonExpired},
		"repeated name in an ignored key":      {keys("repeated name in an ignored key"), ReasonKeySetUnavailable},
		"lone surrogate in an ignored key":     {keys("lone surrogate in an ignored key"), ReasonKeySetUnavailable},
		"unknown claim past the integer range": {rawClaims(t, `"extra":18446744073709551616`), ""},
		"lone surrogate in the header": {func(a *attempt) {
			a.rawHeader = strings.Replace(jsonOf(t, a.header), `"kid":"`, `"kid":"\ud800`, 1)
		}, ReasonMalformed},
		"unknown member in the key set":      {keys("unknown member"), ""},
		"surrogate pair in the key set":      {keys("surrogate pair"), ""},
		"repeated name in the key set":       {keys("repeated name"), ReasonKeySetUnavailable},
		"keys twice in the key set":          {keys("repeated name under keys"), ReasonKeySetUnavailable},
		"lone surrogate in the key set":      {keys("lone surrogate"), ReasonKeySetUnavailable},
		"byte order mark before the key set": {keys("byte order mark"), ReasonKeySetUnavailable},
		"empty entry":                        {authorization(""), ReasonMalformed},
		"8193 bytes":                         {sizedTo(t, 8193), ReasonMalformed},
		"two parts":                          {edited(func(c string) string { return c[:strings.LastIndexByte(c, '.')] }), ReasonMalformed},
		"four parts":                         {edited(func(c string) string { return c + ".AA" }), ReasonMalformed},
		"padding":                            {part(2, func(v string) string { return v + "==" }), ReasonMalformed},
		"line break":                         {part(1, func(v string) string { return v[:4] + "\n" + v[4:] }), ReasonMalformed},
		"carriage return":                    {part(2, func(v string) string { return v + "\r" }), ReasonMalformed},
		"trailing bits":                      {part(2, trailingBits), ReasonMalformed},
		"standard alphabet":                  {part(2, func(v string) string { return "+" + v[1:] }), ReasonMalformed},
		"extra header member":                {headerMember("crit", "x"), ReasonMalformed},
		"header member case":                 {func(a *attempt) { a.header["Alg"] = a.header["alg"]; delete(a.header, "alg") }, ReasonMalformed},
		"no typ":                             {func(a *attempt) { delete(a.header, "typ") }, ReasonMalformed},
		"wrong typ":                          {headerMember("typ", "JWT"), ReasonMalformed},
		"alg none":                           {all(headerMember("alg", "none"), func(a *attempt) { a.signature = func([]byte) []byte { return nil } }), ReasonMalformed},
		"alg HS384":                          {headerMember("alg", "HS384"), ReasonMalformed},
		"alg ES384":                          {headerMember("alg", "ES384"), ReasonMalformed},
		"alg ML-DSA-65":                      {headerMember("alg", "ML-DSA-65"), ReasonMalformed},
		"null kid":                           {headerMember("kid", nil), ReasonMalformed},
		"number kid":                         {headerMember("kid", 1), ReasonMalformed},
		"duplicate header member":            {func(a *attempt) { a.rawHeader = strings.Replace(jsonOf(t, a.header), "{", `{"alg":"ML-DSA-87",`, 1) }, ReasonMalformed},
		"null header":                        {func(a *attempt) { a.rawHeader = "null" }, ReasonMalformed},
		"unknown kid":                        {unknownKey, ReasonUnknownKey},
		"signature of other text":            {otherSignature, ReasonBadSignature},
		"one signature bit changed":          {part(2, flippedBit), ReasonBadSignature},
		"claims changed later":               {part(1, otherTenant), ReasonBadSignature},
		"empty signature":                    {func(a *attempt) { a.signature = func([]byte) []byte { return nil } }, ReasonBadSignature},
		"null payload":                       {func(a *attempt) { a.rawClaims = "null" }, ReasonMalformed},
		"array payload":                      {func(a *attempt) { a.rawClaims = "[]" }, ReasonMalformed},
		"trailing text":                      {func(a *attempt) { a.rawClaims = jsonOf(t, a.claims) + "x" }, ReasonMalformed},
		"duplicate claim":                    {rawClaims(t, `"tenant":"tenant-2"`), ReasonMalformed},
		"duplicate claim under an escape":    {rawClaims(t, `"\u0074enant":"tenant-2"`), ReasonMalformed},
		"no alg":                             {func(a *attempt) { delete(a.header, "alg") }, ReasonMalformed},
		"no kid":                             {func(a *attempt) { delete(a.header, "kid") }, ReasonMalformed},
		"duplicate unknown member":           {rawClaims(t, `"extra":{"a":1,"a":2}`), ReasonMalformed},
		"audience array":                     {claim("aud", []string{testAudience}), ReasonMalformed},
		"string time":                        {claim("iat", "1800000000"), ReasonMalformed},
		"no methods listed":                  {claim("methods", []string{}), ReasonMalformed},
		"seventeen methods":                  {claim("methods", slices.Repeat([]string{testMethod}, 17)), ReasonMalformed},
		"bad method path":                    {claim("methods", []string{testMethod, "/a.S/1M"}), ReasonMalformed},
		"null cnf":                           {cnf(nil), ReasonMalformed},
		"empty cnf":                          {cnf(map[string]any{}), ReasonMalformed},
		"cnf string":                         {cnf(thumbprintOf(certificate)), ReasonMalformed},
		"empty thumbprint":                   {cnf(map[string]any{"x5t#S384": ""}), ReasonMalformed},
		"null thumbprint":                    {cnf(map[string]any{"x5t#S384": nil}), ReasonMalformed},
		"short thumbprint":                   {cnf(map[string]any{"x5t#S384": "AA"}), ReasonMalformed},
		"another confirmation":               {cnf(map[string]any{"x5t#S384": thumbprintOf(certificate), "jkt": "x"}), ReasonMalformed},
		"no lifetime":                        {claim("exp", testNow), ReasonBadLifetime},
		"unbound over 60 seconds":            {claim("exp", testNow+61), ReasonBadLifetime},
		"bound over 300 seconds":             {all(bound, claim("exp", testNow+301)), ReasonBadLifetime},
		"expired":                            {expired, ReasonExpired},
		"not yet valid":                      {early, ReasonNotYetValid},
		"wrong issuer":                       {wrongIssuer, ReasonWrongIssuer},
		"wrong audience":                     {wrongAudience, ReasonWrongAudience},
		"no certificate":                     {unpresented, ReasonBindingMismatch},
		"another certificate":                {all(bound, func(a *attempt) { a.connection = verified(otherCertificate) }), ReasonBindingMismatch},
		"unverified certificate": {all(bound, func(a *attempt) {
			a.connection = tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: certificate}}}
		}), ReasonBindingMismatch},
		"bound to the authority":   {all(bound, claim("cnf", map[string]any{"x5t#S384": thumbprintOf(authority)})), ReasonBindingMismatch},
		"audience with more":       {claim("aud", testAudience+"x"), ReasonWrongAudience},
		"audience cut short":       {claim("aud", testAudience[:len(testAudience)-1]), ReasonWrongAudience},
		"issuer with more":         {claim("iss", testIssuer+"x"), ReasonWrongIssuer},
		"issuer cut short":         {claim("iss", testIssuer[:len(testIssuer)-1]), ReasonWrongIssuer},
		"longer method":            {func(a *attempt) { a.method = testMethod + "X" }, ReasonMethodNotListed},
		"shorter method":           {func(a *attempt) { a.method = testMethod[:len(testMethod)-1] }, ReasonMethodNotListed},
		"method in another case":   {func(a *attempt) { a.method = strings.ToLower(testMethod) }, ReasonMethodNotListed},
		"method not listed":        {unlisted, ReasonMethodNotListed},
		"order: keys, missing":     {all(noKeys, authorization([]string{}...)), ReasonKeySetUnavailable},
		"order: header, key":       {all(unknownKey, headerMember("typ", "JWT")), ReasonMalformed},
		"order: key, signature":    {all(unknownKey, otherSignature), ReasonUnknownKey},
		"order: signature, claims": {all(without("sub"), otherSignature), ReasonBadSignature},
		"order: claims, lifetime":  {all(without("sub"), claim("exp", testNow)), ReasonMalformed},
		"order: lifetime, expired": {all(claim("iat", testNow-200), claim("exp", testNow-100)), ReasonBadLifetime},
		"order: expired, issuer":   {all(expired, wrongIssuer), ReasonExpired},
		"order: early, issuer":     {all(early, wrongIssuer), ReasonNotYetValid},
		"order: issuer, audience":  {all(wrongIssuer, wrongAudience), ReasonWrongIssuer},
		"order: audience, binding": {all(unpresented, wrongAudience), ReasonWrongAudience},
		"order: binding, method":   {all(unpresented, unlisted), ReasonBindingMismatch},
	}
	add := func(label string, want Reason, change func(*attempt)) {
		cases[label] = struct {
			change func(*attempt)
			want   Reason
		}{change, want}
	}
	malformed := func(label string, change func(*attempt)) { add(label, ReasonMalformed, change) }
	object := func(values ...string) map[string]string {
		made := map[string]string{}
		for i := 0; i < len(values); i += 2 {
			made["example."+values[i]] = values[i+1]
		}
		return made
	}
	name := func(matcher, value string) any {
		return map[string]any{"example.name": map[string]any{matcher: []string{value}}}
	}
	nameAndKind := func(name, kind string) any {
		return map[string]any{
			"example.name": map[string]any{"equals": []string{name}},
			"example.kind": map[string]any{"equals": []string{kind}},
		}
	}
	otherDimension := map[string]any{"example.other": map[string]any{"equals": []string{"a"}}}
	exact := restrictedTo(name("equals", "a"))
	prefixed := restrictedTo(name("prefix", "a."))
	either := restrictedTo(nameAndKind("a", "x"), nameAndKind("b", "y"))
	elsewhere := all(claim("methods", []string{testMethod, otherMethod}), func(a *attempt) { a.method = otherMethod })

	add("restricted", "", all(exact, asking(object("name", "a"))))
	add("restricted, no object asked", "", exact)
	add("restricted and bound", "", all(bound, exact))
	add("restricted by prefix", "", all(prefixed, asking(object("name", "a.b"))))
	add("value that is the prefix", "", all(prefixed, asking(object("name", "a."))))
	add("one of equals and prefix", "", all(
		restrictedTo(map[string]any{"example.name": map[string]any{"equals": []string{"b"}, "prefix": []string{"a."}}}),
		asking(object("name", "b"))))
	add("second rule passes", "", all(either, asking(object("name", "b", "kind", "y"))))
	add("value in a dimension no rule names", "", all(exact, asking(object("name", "a", "kind", "x"))))
	add("unrestricted, object asked", "", asking(object()))

	add("value not listed", ReasonRestricted, all(exact, asking(object("name", "b"))))
	add("value longer than an equals", ReasonRestricted, all(exact, asking(object("name", "ab"))))
	add("value in another case", ReasonRestricted, all(exact, asking(object("name", "A"))))
	add("value shorter than the prefix", ReasonRestricted, all(prefixed, asking(object("name", "a"))))
	add("value holding the prefix later", ReasonRestricted, all(prefixed, asking(object("name", "ba."))))
	add("object with no value", ReasonRestricted, all(exact, asking(object())))
	add("empty value of an object", ReasonRestricted, all(exact, asking(object("name", ""))))
	add("value in another dimension", ReasonRestricted, all(exact, asking(object("kind", "a"))))
	add("one dimension of two missing", ReasonRestricted, all(either, asking(object("name", "a"))))
	add("half of each rule", ReasonRestricted, all(either, asking(object("name", "a", "kind", "y"))))

	add("method that does not enforce", ReasonRestrictionNotEnforced, all(exact, elsewhere))
	add("dimension not enforced", ReasonRestrictionNotEnforced, restrictedTo(otherDimension))
	add("dimension of a second rule not enforced", ReasonRestrictionNotEnforced,
		all(restrictedTo(name("equals", "a"), otherDimension), asking(object("name", "a"))))

	add("order: binding, restriction", ReasonBindingMismatch, all(unpresented, restrictedTo(otherDimension)))
	add("order: method, restriction", ReasonMethodNotListed, all(restrictedTo(otherDimension), unlisted))
	add("order: restriction, object", ReasonRestrictionNotEnforced, all(exact, elsewhere, asking(object("name", "b"))))
	malformed("order: restriction claim, lifetime", all(headerMember("typ", "magntre-restricted+jwt"), claim("exp", testNow)))

	malformed("restricted typ without only", headerMember("typ", "magntre-restricted+jwt"))
	malformed("only in an unrestricted token", claim("only", []any{name("equals", "a")}))
	malformed("null only in an unrestricted token", claim("only", nil))
	malformed("only in another case", all(headerMember("typ", "magntre-restricted+jwt"), claim("Only", []any{name("equals", "a")})))
	malformed("restricted typ in another case", all(exact, headerMember("typ", "magntre-restricted+JWT")))
	for label, value := range map[string]any{
		"null only":               nil,
		"empty only":              []any{},
		"only as one rule":        name("equals", "a"),
		"null rule":               []any{nil},
		"empty rule":              []any{map[string]any{}},
		"rule as a string":        []any{"example.name"},
		"second rule empty":       []any{name("equals", "a"), map[string]any{}},
		"null matcher":            []any{map[string]any{"example.name": nil}},
		"empty matcher":           []any{map[string]any{"example.name": map[string]any{}}},
		"matcher as a list":       []any{map[string]any{"example.name": []string{"a"}}},
		"unknown matcher":         []any{name("suffix", "a")},
		"unknown matcher beside":  []any{map[string]any{"example.name": map[string]any{"equals": []string{"a"}, "max": []string{"1"}}}},
		"matcher in another case": []any{name("Equals", "a")},
		"null equals":             []any{map[string]any{"example.name": map[string]any{"equals": nil, "prefix": []string{"a"}}}},
		"empty equals":            []any{map[string]any{"example.name": map[string]any{"equals": []string{}, "prefix": []string{"a"}}}},
		"equals as a string":      []any{map[string]any{"example.name": map[string]any{"equals": "a"}}},
		"empty value in equals":   []any{name("equals", "")},
		"empty value in prefix":   []any{name("prefix", "")},
		"null value in equals":    []any{map[string]any{"example.name": map[string]any{"equals": []any{"a", nil}}}},
		"number value":            []any{map[string]any{"example.name": map[string]any{"equals": []any{1}}}},
		"empty dimension name":    []any{map[string]any{"": map[string]any{"equals": []string{"a"}}}},
		"dimension with a space":  []any{map[string]any{"a b": map[string]any{"equals": []string{"a"}}}},
		"long dimension name":     []any{map[string]any{strings.Repeat("a", 129): map[string]any{"equals": []string{"a"}}}},
	} {
		malformed(label, all(headerMember("typ", "magntre-restricted+jwt"), claim("only", value)))
	}
	malformed("duplicate dimension", all(headerMember("typ", "magntre-restricted+jwt"),
		rawClaims(t, `"only":[{"example.name":{"equals":["a"]},"example.name":{"prefix":["a"]}}]`)))
	for _, name := range []string{"iss", "aud", "sub", "tenant", "methods", "iat", "exp", "jti"} {
		malformed("no "+name, without(name))
		malformed("null "+name, claim(name, nil))
	}
	for _, name := range []string{"iss", "aud", "sub", "tenant", "jti"} {
		malformed("empty "+name, claim(name, ""))
		malformed("long "+name, claim(name, strings.Repeat("a", 129)))
		malformed(name+" with a space", claim(name, "a b"))
	}
	return cases
}

func TestVerify(t *testing.T) {
	cases := verifierCases(t)
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		c := cases[name]
		a := newAttempt(t)
		c.change(a)
		claims, err := newVerifier(t, &source{current: a.keys(t)}, time.Unix(testNow, 0)).Verify(t.Context(), a.request(t))
		if got := reasonOf(t, permitted(claims, err, a.object)); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
		tenant := ""
		if err == nil {
			tenant, _ = a.claims["tenant"].(string)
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
	a := newAttempt(t)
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
		"the key arrives":      {a.keys(t), ""},
		"still unknown":        {old, ReasonUnknownKey},
		"nothing new":          {nil, ReasonUnknownKey},
		"the new set is stale": {keySet(t, now.Add(-time.Hour), jwk(testKey().PublicKey())), ReasonUnknownKey},
	}
	request := a.request(t)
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
	keys := &source{current: a.keys(t)}
	if _, err := newVerifier(t, keys, now).Verify(t.Context(), request); err != nil || keys.refreshes != 0 {
		t.Errorf("a known key: %v, %d refreshes", err, keys.refreshes)
	}
}

func TestRefusalHoldsOnlyWhatMayBeLogged(t *testing.T) {
	cases := verifierCases(t)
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
		a := newAttempt(t)
		cases[name].change(a)
		request := a.request(t)
		claims, err := newVerifier(t, &source{current: a.keys(t)}, time.Unix(testNow, 0)).Verify(t.Context(), request)
		err = permitted(claims, err, a.object)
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
	a := newAttempt(t)
	restrictedTo(map[string]any{"example.name": map[string]any{"equals": []string{"a"}}})(a)
	declared := Dimensions{"example.name": {testMethod}}
	now := time.Unix(testNow, 0)
	verifier, err := NewVerifier(testIssuer, testAudience, declared, &source{current: a.keys(t)}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	declared["example.name"][0] = otherMethod
	delete(declared, "example.name")

	if _, err := verifier.Verify(t.Context(), a.request(t)); err != nil {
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
	for _, c := range verifierCases(t) {
		if c.want != "" {
			tested = append(tested, string(c.want))
		}
	}
	slices.Sort(listed)
	slices.Sort(tested)
	if listed, tested = slices.Compact(listed), slices.Compact(tested); !slices.Equal(listed, tested) {
		t.Errorf("the specification lists %v, the cases cover %v", listed, tested)
	}
}

func FuzzVerify(f *testing.F) {
	a := newAttempt(f)
	f.Add(a.request(f).Authorization[0])
	f.Add("Bearer e30.e30.")
	restricted := newAttempt(f)
	restrictedTo(map[string]any{"example.name": map[string]any{"prefix": []string{"a"}}})(restricted)
	f.Add(restricted.request(f).Authorization[0])
	f.Add("Bearer ..")
	verifier := newVerifier(f, &source{current: a.keys(f)}, time.Unix(testNow, 0))
	f.Fuzz(func(t *testing.T, authorization string) {
		request := Request{Authorization: []string{authorization}, Method: testMethod}
		if _, err := verifier.Verify(t.Context(), request); err != nil {
			reasonOf(t, err)
		}
	})
}
