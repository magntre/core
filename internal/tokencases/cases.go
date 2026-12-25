package tokencases

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/magntre/core/internal/syntax"
)

type Setup struct {
	Now              int64
	Issuer           string
	Audience         string
	Tenant           string
	Method           string
	OtherMethod      string
	Key              *mldsa.PrivateKey
	KeyID            string
	Certificate      []byte
	OtherCertificate []byte
	Authority        []byte
}

type Case struct {
	Change func(*Attempt)
	Want   string
}

type Request struct {
	Authorization []string
	Method        string
	Connection    tls.ConnectionState
}

func (s Setup) Attempt(c Case) *Attempt {
	a := &Attempt{
		Header: map[string]any{"alg": "ML-DSA-87", "kid": s.KeyID, "typ": "magntre+jwt"},
		Claims: map[string]any{
			"iss": s.Issuer, "aud": s.Audience, "sub": "caller", "tenant": s.Tenant,
			"methods": []string{s.Method}, "iat": s.Now, "exp": s.Now + 60, "jti": "identifier",
		},
		Method: s.Method,
		KeySet: "default",
		form:   "Bearer %s",
		setup:  s,
	}
	c.Change(a)
	return a
}

func (s Setup) sign(message []byte, context string) []byte {
	signature, err := s.Key.Sign(nil, message, &mldsa.Options{Context: context})
	if err != nil {
		panic(fmt.Sprintf("tokencases: signing: %v", err))
	}
	return signature
}

func (s Setup) verified(der []byte) tls.ConnectionState {
	return tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: der}, {Raw: s.Authority}}}}
}

func thumbprintOf(der []byte) string {
	digest := sha512.Sum384(der)
	return syntax.EncodeBase64(digest[:])
}

func jsonOf(value any) string {
	encoded, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		panic(fmt.Sprintf("tokencases: encoding: %v", err))
	}
	return string(encoded)
}

func exponential(value int64) string {
	return strings.Replace(strconv.FormatFloat(float64(value), 'e', -1, 64), "e+0", "e", 1)
}

type Attempt struct {
	Header        map[string]any
	Claims        map[string]any
	rawHeader     string
	rawClaims     string
	signature     func([]byte) []byte
	edit          func(string) string
	Authorization []string
	form          string
	Connection    tls.ConnectionState
	Method        string
	KeySet        string
	KeySetAge     time.Duration
	Object        map[string]string
	setup         Setup
}

func (a *Attempt) Request() Request {
	head, body := a.rawHeader, a.rawClaims
	if head == "" {
		head = jsonOf(a.Header)
	}
	if body == "" {
		body = jsonOf(a.Claims)
	}
	input := syntax.EncodeBase64([]byte(head)) + "." + syntax.EncodeBase64([]byte(body))
	signature := func(message []byte) []byte { return a.setup.sign(message, "") }
	if a.signature != nil {
		signature = a.signature
	}
	compact := input + "." + syntax.EncodeBase64(signature([]byte(input)))
	if a.edit != nil {
		compact = a.edit(compact)
	}
	authorization := []string{fmt.Sprintf(a.form, compact)}
	if a.Authorization != nil {
		authorization = a.Authorization
	}
	return Request{Authorization: authorization, Method: a.Method, Connection: a.Connection}
}

func restrictedTo(rules ...any) func(*Attempt) {
	return all(headerMember("typ", "magntre-restricted+jwt"), claim("only", rules))
}

func asking(object map[string]string) func(*Attempt) {
	return func(a *Attempt) { a.Object = object }
}

func claim(name string, value any) func(*Attempt) {
	return func(a *Attempt) { a.Claims[name] = value }
}

func without(name string) func(*Attempt) {
	return func(a *Attempt) { delete(a.Claims, name) }
}

func headerMember(name string, value any) func(*Attempt) {
	return func(a *Attempt) { a.Header[name] = value }
}

func edited(edit func(string) string) func(*Attempt) {
	return func(a *Attempt) { a.edit = edit }
}

func authorization(values ...string) func(*Attempt) {
	return func(a *Attempt) { a.Authorization = values }
}

func (s Setup) bound(a *Attempt) {
	a.Claims["cnf"] = map[string]any{"x5t#S384": thumbprintOf(s.Certificate)}
	a.Connection = s.verified(s.Certificate)
}

func all(changes ...func(*Attempt)) func(*Attempt) {
	return func(a *Attempt) {
		for _, change := range changes {
			change(a)
		}
	}
}

func rawClaims(extra string) func(*Attempt) {
	return func(a *Attempt) { a.rawClaims = strings.TrimSuffix(jsonOf(a.Claims), "}") + "," + extra + "}" }
}

func sizedTo(size int) func(*Attempt) {
	return func(a *Attempt) {
		a.Claims["pad"] = ""
		fixed := len(syntax.EncodeBase64([]byte(jsonOf(a.Header)))) + 2 + len(syntax.EncodeBase64(make([]byte, mldsa.MLDSA87SignatureSize)))
		for length := 0; ; length++ {
			a.Claims["pad"] = strings.Repeat("p", length)
			total := fixed + len(syntax.EncodeBase64([]byte(jsonOf(a.Claims))))
			if total == size {
				return
			}
			if total > size {
				panic(fmt.Sprintf("tokencases: no token has %d bytes", size))
			}
		}
	}
}

func form(value string) func(*Attempt) {
	return func(a *Attempt) { a.form = value }
}

func Table(s Setup) map[string]Case {
	part := func(index int, change func(string) string) func(*Attempt) {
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
				panic("tokencases: the part is not base64url")
			}
			return syntax.EncodeBase64(change(decoded))
		}
	}
	flippedBit := bytesOf(func(signature []byte) []byte {
		signature[0] ^= 1
		return signature
	})
	otherTenant := bytesOf(func(claims []byte) []byte {
		return bytes.Replace(claims, []byte(s.Tenant), []byte("tenant-2"), 1)
	})
	otherSignature := func(a *Attempt) {
		a.signature = func([]byte) []byte { return s.sign([]byte("another message"), "") }
	}
	keys := func(name string) func(*Attempt) {
		return func(a *Attempt) { a.KeySet = name }
	}
	aged := func(age time.Duration) func(*Attempt) {
		return func(a *Attempt) { a.KeySetAge = age }
	}
	signedWithContext := func(a *Attempt) {
		a.signature = func(message []byte) []byte {
			return s.sign(message, "magntre")
		}
	}
	noKeys := keys("none")
	called := func(path string) func(*Attempt) {
		return all(claim("methods", []string{path}), func(a *Attempt) { a.Method = path })
	}
	listed := func(path string) func(*Attempt) {
		return claim("methods", []string{s.Method, path})
	}
	unknownKey := headerMember("kid", "unknown")
	expired := all(claim("iat", s.Now-91), claim("exp", s.Now-31))
	early := all(claim("iat", s.Now+31), claim("exp", s.Now+91))
	wrongIssuer := claim("iss", "other")
	wrongAudience := claim("aud", "other")
	unpresented := all(s.bound, func(a *Attempt) { a.Connection = tls.ConnectionState{} })
	unlisted := func(a *Attempt) { a.Method = s.OtherMethod }
	cnf := func(value any) func(*Attempt) { return all(s.bound, claim("cnf", value)) }

	cases := map[string]Case{
		"accepted":                            {func(*Attempt) {}, ""},
		"accepted bound":                      {s.bound, ""},
		"longest bound lifetime":              {all(s.bound, claim("exp", s.Now+300)), ""},
		"certificate without cnf":             {func(a *Attempt) { a.Connection = s.verified(s.Certificate) }, ""},
		"unknown claim":                       {claim("extra", []any{1}), ""},
		"unknown null claim":                  {claim("extra", nil), ""},
		"expired within allowance":            {all(claim("iat", s.Now-90), claim("exp", s.Now-30)), ""},
		"early within allowance":              {all(claim("iat", s.Now+30), claim("exp", s.Now+90)), ""},
		"8192 bytes":                          {sizedTo(8192), ""},
		"key set 10 minutes old":              {aged(10 * time.Minute), ""},
		"other keys beside it":                {keys("other keys beside it"), ""},
		"sixteen methods":                     {claim("methods", slices.Repeat([]string{s.Method}, 16)), ""},
		"shortest tenant":                     {claim("tenant", "!"), ""},
		"tenant with a control character":     {claim("tenant", "tenant\t1"), "MALFORMED"},
		"expiry with a fraction":              {all(without("exp"), rawClaims(fmt.Sprintf(`"exp":%d.0`, s.Now+60))), "MALFORMED"},
		"underscores in a method":             {called("/_a.b_2.S_/_m1"), ""},
		"header not in UTF-8":                 {func(a *Attempt) { a.rawHeader = strings.Replace(jsonOf(a.Header), "magntre+jwt", "\xff", 1) }, "MALFORMED"},
		"methods as one string":               {claim("methods", s.Method), "MALFORMED"},
		"method with an empty name":           {listed("/a.S/"), "MALFORMED"},
		"method with a hyphen":                {listed("/a-b.S/M"), "MALFORMED"},
		"thumbprint in the standard alphabet": {cnf(map[string]any{"x5t#S384": "+" + thumbprintOf(s.Certificate)[1:]}), "MALFORMED"},
		"shortest sub":                        {claim("sub", "!"), ""},
		"longest sub":                         {claim("sub", strings.Repeat("~", 128)), ""},
		"shortest jti":                        {claim("jti", "!"), ""},
		"longest jti":                         {claim("jti", strings.Repeat("~", 128)), ""},
		"longest tenant":                      {claim("tenant", strings.Repeat("~", 128)), ""},
		"shortest lifetime":                   {claim("exp", s.Now+1), ""},
		"method without a package":            {called("/Service/Method"), ""},
		"no key set":                          {noKeys, "KEY_SET_UNAVAILABLE"},
		"empty key set":                       {keys("empty"), "KEY_SET_UNAVAILABLE"},
		"stale key set":                       {aged(10*time.Minute + time.Second), "KEY_SET_UNAVAILABLE"},
		"only a key with a wrong kid":         {keys("wrong kid"), "KEY_SET_UNAVAILABLE"},
		"private member":                      {keys("private member"), "KEY_SET_UNAVAILABLE"},
		"private member of another type":      {keys("private member of another type"), "KEY_SET_UNAVAILABLE"},
		"only a key of another type":          {keys("another type"), "KEY_SET_UNAVAILABLE"},
		"only a key of another algorithm":     {keys("another algorithm"), "KEY_SET_UNAVAILABLE"},
		"only a key with a short pub":         {keys("short pub"), "KEY_SET_UNAVAILABLE"},
		"only a key with a line break in pub": {keys("line break in pub"), "KEY_SET_UNAVAILABLE"},
		"signature with a context":            {signedWithContext, "BAD_SIGNATURE"},
		"tenant with a delete character":      {claim("tenant", "tenant\x7f"), "MALFORMED"},
		"tenant outside ASCII":                {claim("tenant", "tenant-é"), "MALFORMED"},
		"method without a slash first":        {listed("a.S/M"), "MALFORMED"},
		"method without a service":            {listed("/M"), "MALFORMED"},
		"empty package part":                  {listed("/a..S/M"), "MALFORMED"},
		"method with a slash last":            {listed("/a.S/M/"), "MALFORMED"},
		"long thumbprint":                     {cnf(map[string]any{"x5t#S384": thumbprintOf(s.Certificate) + "A"}), "MALFORMED"},
		"thumbprint with padding":             {cnf(map[string]any{"x5t#S384": thumbprintOf(s.Certificate)[:63] + "="}), "MALFORMED"},
		"ends before it starts":               {claim("exp", s.Now-1), "BAD_LIFETIME"},
		"no authorization":                    {authorization([]string{}...), "MISSING_TOKEN"},
		"two entries":                         {authorization("Bearer a.b.c", "Bearer a.b.c"), "MALFORMED"},
		"lowercase bearer":                    {form("bearer %s"), "MALFORMED"},
		"two spaces after Bearer":             {form("Bearer  %s"), "MALFORMED"},
		"no Bearer":                           {form("%s"), "MALFORMED"},
		"space after the token":               {form("Bearer %s "), "MALFORMED"},
		"time with a fraction":                {all(without("iat"), rawClaims(fmt.Sprintf(`"iat":%d.0`, s.Now))), "MALFORMED"},
		"time with an exponent":               {all(without("iat"), rawClaims(`"iat":`+exponential(s.Now))), "MALFORMED"},
		"claims not in UTF-8":                 {rawClaims("\"extra\":\"\xff\""), "MALFORMED"},
		"lone surrogate in an unknown claim":  {rawClaims(`"extra":"\ud800"`), "MALFORMED"},
		"lone surrogate in the subject": {func(a *Attempt) {
			a.rawClaims = strings.Replace(jsonOf(a.Claims), `"sub":"`, `"sub":"\ud800`, 1)
		}, "MALFORMED"},
		"surrogate written as bytes":           {rawClaims("\"extra\":\"\xed\xa0\x80\""), "MALFORMED"},
		"lone surrogate in a claim name":       {rawClaims(`"\udc00":1`), "MALFORMED"},
		"surrogate pair in an unknown claim":   {rawClaims(`"extra":"\ud83d\ude00"`), ""},
		"unknown claim with a huge number":     {rawClaims(`"extra":1e999`), ""},
		"byte order mark before the header":    {func(a *Attempt) { a.rawHeader = "\ufeff" + jsonOf(a.Header) }, "MALFORMED"},
		"byte order mark before the claims":    {func(a *Attempt) { a.rawClaims = "\ufeff" + jsonOf(a.Claims) }, "MALFORMED"},
		"expiry past the integer range":        {all(without("exp"), rawClaims(`"exp":9223372036854775808`)), "MALFORMED"},
		"time before the integer range":        {all(without("iat"), rawClaims(`"iat":-9223372036854775809`)), "MALFORMED"},
		"largest times":                        {all(claim("iat", int64(math.MaxInt64-60)), claim("exp", int64(math.MaxInt64))), "NOT_YET_VALID"},
		"smallest times":                       {all(claim("iat", int64(math.MinInt64)), claim("exp", int64(math.MinInt64+60))), "EXPIRED"},
		"repeated name in an ignored key":      {keys("repeated name in an ignored key"), "KEY_SET_UNAVAILABLE"},
		"lone surrogate in an ignored key":     {keys("lone surrogate in an ignored key"), "KEY_SET_UNAVAILABLE"},
		"unknown claim past the integer range": {rawClaims(`"extra":18446744073709551616`), ""},
		"lone surrogate in the header": {func(a *Attempt) {
			a.rawHeader = strings.Replace(jsonOf(a.Header), `"kid":"`, `"kid":"\ud800`, 1)
		}, "MALFORMED"},
		"unknown member in the key set":      {keys("unknown member"), ""},
		"surrogate pair in the key set":      {keys("surrogate pair"), ""},
		"repeated name in the key set":       {keys("repeated name"), "KEY_SET_UNAVAILABLE"},
		"keys twice in the key set":          {keys("repeated name under keys"), "KEY_SET_UNAVAILABLE"},
		"lone surrogate in the key set":      {keys("lone surrogate"), "KEY_SET_UNAVAILABLE"},
		"byte order mark before the key set": {keys("byte order mark"), "KEY_SET_UNAVAILABLE"},
		"empty entry":                        {authorization(""), "MALFORMED"},
		"8193 bytes":                         {sizedTo(8193), "MALFORMED"},
		"two parts":                          {edited(func(c string) string { return c[:strings.LastIndexByte(c, '.')] }), "MALFORMED"},
		"four parts":                         {edited(func(c string) string { return c + ".AA" }), "MALFORMED"},
		"padding":                            {part(2, func(v string) string { return v + "==" }), "MALFORMED"},
		"line break":                         {part(1, func(v string) string { return v[:4] + "\n" + v[4:] }), "MALFORMED"},
		"carriage return":                    {part(2, func(v string) string { return v + "\r" }), "MALFORMED"},
		"trailing bits":                      {part(2, trailingBits), "MALFORMED"},
		"standard alphabet":                  {part(2, func(v string) string { return "+" + v[1:] }), "MALFORMED"},
		"extra header member":                {headerMember("crit", "x"), "MALFORMED"},
		"header member case":                 {func(a *Attempt) { a.Header["Alg"] = a.Header["alg"]; delete(a.Header, "alg") }, "MALFORMED"},
		"no typ":                             {func(a *Attempt) { delete(a.Header, "typ") }, "MALFORMED"},
		"wrong typ":                          {headerMember("typ", "JWT"), "MALFORMED"},
		"alg none":                           {all(headerMember("alg", "none"), func(a *Attempt) { a.signature = func([]byte) []byte { return nil } }), "MALFORMED"},
		"alg HS384":                          {headerMember("alg", "HS384"), "MALFORMED"},
		"alg ES384":                          {headerMember("alg", "ES384"), "MALFORMED"},
		"alg ML-DSA-65":                      {headerMember("alg", "ML-DSA-65"), "MALFORMED"},
		"null kid":                           {headerMember("kid", nil), "MALFORMED"},
		"number kid":                         {headerMember("kid", 1), "MALFORMED"},
		"duplicate header member":            {func(a *Attempt) { a.rawHeader = strings.Replace(jsonOf(a.Header), "{", `{"alg":"ML-DSA-87",`, 1) }, "MALFORMED"},
		"null header":                        {func(a *Attempt) { a.rawHeader = "null" }, "MALFORMED"},
		"unknown kid":                        {unknownKey, "UNKNOWN_KEY"},
		"signature of other text":            {otherSignature, "BAD_SIGNATURE"},
		"one signature bit changed":          {part(2, flippedBit), "BAD_SIGNATURE"},
		"claims changed later":               {part(1, otherTenant), "BAD_SIGNATURE"},
		"empty signature":                    {func(a *Attempt) { a.signature = func([]byte) []byte { return nil } }, "BAD_SIGNATURE"},
		"null payload":                       {func(a *Attempt) { a.rawClaims = "null" }, "MALFORMED"},
		"array payload":                      {func(a *Attempt) { a.rawClaims = "[]" }, "MALFORMED"},
		"trailing text":                      {func(a *Attempt) { a.rawClaims = jsonOf(a.Claims) + "x" }, "MALFORMED"},
		"duplicate claim":                    {rawClaims(`"tenant":"tenant-2"`), "MALFORMED"},
		"duplicate claim under an escape":    {rawClaims(`"\u0074enant":"tenant-2"`), "MALFORMED"},
		"no alg":                             {func(a *Attempt) { delete(a.Header, "alg") }, "MALFORMED"},
		"no kid":                             {func(a *Attempt) { delete(a.Header, "kid") }, "MALFORMED"},
		"duplicate unknown member":           {rawClaims(`"extra":{"a":1,"a":2}`), "MALFORMED"},
		"audience array":                     {claim("aud", []string{s.Audience}), "MALFORMED"},
		"string time":                        {claim("iat", "1800000000"), "MALFORMED"},
		"no methods listed":                  {claim("methods", []string{}), "MALFORMED"},
		"seventeen methods":                  {claim("methods", slices.Repeat([]string{s.Method}, 17)), "MALFORMED"},
		"bad method path":                    {claim("methods", []string{s.Method, "/a.S/1M"}), "MALFORMED"},
		"null cnf":                           {cnf(nil), "MALFORMED"},
		"empty cnf":                          {cnf(map[string]any{}), "MALFORMED"},
		"cnf string":                         {cnf(thumbprintOf(s.Certificate)), "MALFORMED"},
		"empty thumbprint":                   {cnf(map[string]any{"x5t#S384": ""}), "MALFORMED"},
		"null thumbprint":                    {cnf(map[string]any{"x5t#S384": nil}), "MALFORMED"},
		"short thumbprint":                   {cnf(map[string]any{"x5t#S384": "AA"}), "MALFORMED"},
		"another confirmation":               {cnf(map[string]any{"x5t#S384": thumbprintOf(s.Certificate), "jkt": "x"}), "MALFORMED"},
		"no lifetime":                        {claim("exp", s.Now), "BAD_LIFETIME"},
		"unbound over 60 seconds":            {claim("exp", s.Now+61), "BAD_LIFETIME"},
		"bound over 300 seconds":             {all(s.bound, claim("exp", s.Now+301)), "BAD_LIFETIME"},
		"expired":                            {expired, "EXPIRED"},
		"not yet valid":                      {early, "NOT_YET_VALID"},
		"wrong issuer":                       {wrongIssuer, "WRONG_ISSUER"},
		"wrong audience":                     {wrongAudience, "WRONG_AUDIENCE"},
		"no certificate":                     {unpresented, "BINDING_MISMATCH"},
		"another certificate":                {all(s.bound, func(a *Attempt) { a.Connection = s.verified(s.OtherCertificate) }), "BINDING_MISMATCH"},
		"unverified certificate": {all(s.bound, func(a *Attempt) {
			a.Connection = tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: s.Certificate}}}
		}), "BINDING_MISMATCH"},
		"bound to the authority":   {all(s.bound, claim("cnf", map[string]any{"x5t#S384": thumbprintOf(s.Authority)})), "BINDING_MISMATCH"},
		"audience with more":       {claim("aud", s.Audience+"x"), "WRONG_AUDIENCE"},
		"audience cut short":       {claim("aud", s.Audience[:len(s.Audience)-1]), "WRONG_AUDIENCE"},
		"issuer with more":         {claim("iss", s.Issuer+"x"), "WRONG_ISSUER"},
		"issuer cut short":         {claim("iss", s.Issuer[:len(s.Issuer)-1]), "WRONG_ISSUER"},
		"longer method":            {func(a *Attempt) { a.Method = s.Method + "X" }, "METHOD_NOT_LISTED"},
		"shorter method":           {func(a *Attempt) { a.Method = s.Method[:len(s.Method)-1] }, "METHOD_NOT_LISTED"},
		"method in another case":   {func(a *Attempt) { a.Method = strings.ToLower(s.Method) }, "METHOD_NOT_LISTED"},
		"method not listed":        {unlisted, "METHOD_NOT_LISTED"},
		"order: keys, missing":     {all(noKeys, authorization([]string{}...)), "KEY_SET_UNAVAILABLE"},
		"order: header, key":       {all(unknownKey, headerMember("typ", "JWT")), "MALFORMED"},
		"order: key, signature":    {all(unknownKey, otherSignature), "UNKNOWN_KEY"},
		"order: signature, claims": {all(without("sub"), otherSignature), "BAD_SIGNATURE"},
		"order: claims, lifetime":  {all(without("sub"), claim("exp", s.Now)), "MALFORMED"},
		"order: lifetime, expired": {all(claim("iat", s.Now-200), claim("exp", s.Now-100)), "BAD_LIFETIME"},
		"order: expired, issuer":   {all(expired, wrongIssuer), "EXPIRED"},
		"order: early, issuer":     {all(early, wrongIssuer), "NOT_YET_VALID"},
		"order: issuer, audience":  {all(wrongIssuer, wrongAudience), "WRONG_ISSUER"},
		"order: audience, binding": {all(unpresented, wrongAudience), "WRONG_AUDIENCE"},
		"order: binding, method":   {all(unpresented, unlisted), "BINDING_MISMATCH"},
	}
	add := func(label string, want string, change func(*Attempt)) {
		cases[label] = Case{change, want}
	}
	malformed := func(label string, change func(*Attempt)) { add(label, "MALFORMED", change) }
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
	elsewhere := all(claim("methods", []string{s.Method, s.OtherMethod}), func(a *Attempt) { a.Method = s.OtherMethod })

	add("restricted", "", all(exact, asking(object("name", "a"))))
	add("restricted, no object asked", "", exact)
	add("restricted and bound", "", all(s.bound, exact))
	add("restricted by prefix", "", all(prefixed, asking(object("name", "a.b"))))
	add("value that is the prefix", "", all(prefixed, asking(object("name", "a."))))
	add("one of equals and prefix", "", all(
		restrictedTo(map[string]any{"example.name": map[string]any{"equals": []string{"b"}, "prefix": []string{"a."}}}),
		asking(object("name", "b"))))
	add("second rule passes", "", all(either, asking(object("name", "b", "kind", "y"))))
	add("value in a dimension no rule names", "", all(exact, asking(object("name", "a", "kind", "x"))))
	add("unrestricted, object asked", "", asking(object()))

	add("value not listed", "RESTRICTED", all(exact, asking(object("name", "b"))))
	add("value longer than an equals", "RESTRICTED", all(exact, asking(object("name", "ab"))))
	add("value in another case", "RESTRICTED", all(exact, asking(object("name", "A"))))
	add("value shorter than the prefix", "RESTRICTED", all(prefixed, asking(object("name", "a"))))
	add("value holding the prefix later", "RESTRICTED", all(prefixed, asking(object("name", "ba."))))
	add("object with no value", "RESTRICTED", all(exact, asking(object())))
	add("empty value of an object", "RESTRICTED", all(exact, asking(object("name", ""))))
	add("value in another dimension", "RESTRICTED", all(exact, asking(object("kind", "a"))))
	add("one dimension of two missing", "RESTRICTED", all(either, asking(object("name", "a"))))
	add("half of each rule", "RESTRICTED", all(either, asking(object("name", "a", "kind", "y"))))

	add("method that does not enforce", "RESTRICTION_NOT_ENFORCED", all(exact, elsewhere))
	add("dimension not enforced", "RESTRICTION_NOT_ENFORCED", restrictedTo(otherDimension))
	add("dimension of a second rule not enforced", "RESTRICTION_NOT_ENFORCED",
		all(restrictedTo(name("equals", "a"), otherDimension), asking(object("name", "a"))))

	add("order: binding, restriction", "BINDING_MISMATCH", all(unpresented, restrictedTo(otherDimension)))
	add("order: method, restriction", "METHOD_NOT_LISTED", all(restrictedTo(otherDimension), unlisted))
	add("order: restriction, object", "RESTRICTION_NOT_ENFORCED", all(exact, elsewhere, asking(object("name", "b"))))
	malformed("order: restriction claim, lifetime", all(headerMember("typ", "magntre-restricted+jwt"), claim("exp", s.Now)))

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
		rawClaims(`"only":[{"example.name":{"equals":["a"]},"example.name":{"prefix":["a"]}}]`)))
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
