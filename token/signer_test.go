package token

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
)

var testKey = sync.OnceValue(func() *mldsa.PrivateKey {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		panic(err)
	}
	return key
})

type fakeKey struct {
	signature []byte
	err       error
	calls     int
}

func (*fakeKey) Public() crypto.PublicKey {
	return testKey().PublicKey()
}

func (f *fakeKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	f.calls++
	return f.signature, f.err
}

func newSigner(t testing.TB, key crypto.Signer) *Signer {
	t.Helper()
	signer, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func signingClaims() Claims {
	claims := validClaims()
	claims.ID = ""
	return claims
}

func decodePart(t *testing.T, part string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(part)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func members(t *testing.T, object []byte) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(object, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestSign(t *testing.T) {
	key := testKey()
	token, id, err := newSigner(t, key).Sign(signingClaims())
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token.Reveal(), ".")
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}

	wantHeader := `{"alg":"ML-DSA-87","kid":"` + KeyID(key.PublicKey()) + `","typ":"magntre+jwt"}`
	if got := string(decodePart(t, parts[0])); got != wantHeader {
		t.Errorf("header %s", got)
	}

	body := members(t, decodePart(t, parts[1]))
	want := map[string]any{
		"iss": "core", "aud": "target", "sub": "caller", "tenant": "tenant-1",
		"methods": []any{"/example.v1.Service/Method"},
		"iat":     float64(1_800_000_000), "exp": float64(1_800_000_060), "jti": id,
	}
	if got, expected := marshal(t, body), marshal(t, want); got != expected {
		t.Errorf("claims %s, want %s", got, expected)
	}
	if !strings.Contains(string(decodePart(t, parts[1])), `"iat":1800000000,"exp":1800000060`) {
		t.Error("the times are not integers")
	}

	signed := []byte(parts[0] + "." + parts[1])
	if err := mldsa.Verify(key.PublicKey(), signed, decodePart(t, parts[2]), nil); err != nil {
		t.Error(err)
	}
}

func marshal(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestSignBoundToACertificate(t *testing.T) {
	claims := signingClaims()
	claims.CertificateThumbprint = thumbprint()
	token, _, err := newSigner(t, testKey()).Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	body := members(t, decodePart(t, strings.Split(token.Reveal(), ".")[1]))
	names := slices.Sorted(maps.Keys(body))
	if want := []string{"aud", "cnf", "exp", "iat", "iss", "jti", "methods", "sub", "tenant"}; !slices.Equal(names, want) {
		t.Errorf("claims %v", names)
	}
	if got := marshal(t, body["cnf"]); got != `{"x5t#S384":"`+thumbprint()+`"}` {
		t.Errorf("cnf %s", got)
	}
}

func TestSignRestricted(t *testing.T) {
	claims := signingClaims()
	claims.Only = []Rule{{"example.name": {Prefix: []string{"a."}}}}
	token, _, err := newSigner(t, testKey()).Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token.Reveal(), ".")
	if got := members(t, decodePart(t, parts[0]))["typ"]; got != "magntre-restricted+jwt" {
		t.Errorf("typ %v", got)
	}
	if got := marshal(t, members(t, decodePart(t, parts[1]))["only"]); got != `[{"example.name":{"prefix":["a."]}}]` {
		t.Errorf("only %s", got)
	}
}

func TestSignSetsTheIdentifier(t *testing.T) {
	signer := newSigner(t, &fakeKey{signature: make([]byte, mldsa.MLDSA87SignatureSize)})
	_, first, err := signer.Sign(signingClaims())
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := signer.Sign(signingClaims())
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Error("two tokens have one jti")
	}
	if decoded := decodePart(t, first); len(decoded) != 16 {
		t.Errorf("jti holds %d bytes", len(decoded))
	}
	if _, _, err := signer.Sign(validClaims()); err == nil {
		t.Error("a jti from the caller was accepted")
	}
}

func TestSignDoesNotUseTheKeyForRefusedClaims(t *testing.T) {
	key := &fakeKey{}
	claims := signingClaims()
	claims.Methods = nil
	if _, _, err := newSigner(t, key).Sign(claims); err == nil {
		t.Error("accepted")
	}
	if key.calls != 0 {
		t.Error("the key was used")
	}
}

func TestSignSizeLimit(t *testing.T) {
	key := &fakeKey{signature: make([]byte, mldsa.MLDSA87SignatureSize)}
	signer := newSigner(t, key)
	sign := func(length int) (Token, error) {
		claims := signingClaims()
		claims.Methods = []string{"/a.S/" + strings.Repeat("m", length)}
		token, _, err := signer.Sign(claims)
		return token, err
	}
	tooLong := 1 + sort.Search(2000, func(i int) bool {
		_, err := sign(i + 1)
		return errors.Is(err, ErrTooLarge)
	})

	token, err := sign(tooLong - 1)
	if err != nil {
		t.Fatal(err)
	}
	if size := len(token.Reveal()); size != 8192 {
		t.Errorf("the largest token is %d bytes", size)
	}
	calls := key.calls
	if _, err := sign(tooLong); !errors.Is(err, ErrTooLarge) {
		t.Errorf("one byte more: %v", err)
	}
	if key.calls != calls {
		t.Error("the key was used for a token that is too large")
	}
}

func TestSignReportsTheKeyFailing(t *testing.T) {
	failure := errors.New("unavailable")
	if _, _, err := newSigner(t, &fakeKey{err: failure}).Sign(signingClaims()); !errors.Is(err, failure) {
		t.Errorf("got %v", err)
	}
	if _, _, err := newSigner(t, &fakeKey{signature: []byte("short")}).Sign(signingClaims()); err == nil {
		t.Error("a short signature was accepted")
	}
}

func TestNewSignerRefusesOtherKeys(t *testing.T) {
	smaller, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	_, classical, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"none": nil, "ML-DSA-65": smaller, "Ed25519": classical} {
		if _, err := NewSigner(key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyID(t *testing.T) {
	file, err := os.ReadFile("testdata/public-key.b64url")
	if err != nil {
		t.Fatal(err)
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA87(), decodePart(t, strings.TrimSpace(string(file))))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := KeyID(public), "r_Gno1W5EoLyUeKa74r5cPH0nezYvB-wL-iRT-JOWR6KsR9X_eZuRZxLbxat64rp"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func BenchmarkSign(b *testing.B) {
	signer := newSigner(b, testKey())
	claims := signingClaims()
	for b.Loop() {
		if _, _, err := signer.Sign(claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	key := testKey()
	token, _, err := newSigner(b, key).Sign(signingClaims())
	if err != nil {
		b.Fatal(err)
	}
	compact := token.Reveal()
	end := strings.LastIndexByte(compact, '.')
	signed := []byte(compact[:end])
	signature, err := base64.RawURLEncoding.DecodeString(compact[end+1:])
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := mldsa.Verify(key.PublicKey(), signed, signature, nil); err != nil {
			b.Fatal(err)
		}
	}
}
