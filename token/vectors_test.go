package token

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/internal/tokencases"
)

const (
	vectorVersion  = 3
	vectorDigest   = "-gnu7q_roVmCEO60AlVvsYKlVdUjAm50DEUujUbil7-ZtrBfhQjyG-zky_4kJY47"
	generatedFile  = "../docs/spec/vectors/token.json"
	signedOutside  = "../docs/spec/vectors/openssl.json"
	regenerateHint = "run ./dev go test ./token -run TestUpdateVectors -update-vectors"
)

var updateVectors = flag.Bool("update-vectors", false, "write the conformance vectors")

type vectorSet struct {
	Version      int                       `json:"version"`
	Issuer       string                    `json:"issuer"`
	Audience     string                    `json:"audience"`
	Now          int64                     `json:"now"`
	Dimensions   Dimensions                `json:"dimensions"`
	Certificates map[string]string         `json:"certificates"`
	KeySets      map[string]jsontext.Value `json:"keySets"`
	KeySetTexts  map[string]string         `json:"keySetTexts,omitzero"`
	Cases        []vector                  `json:"cases"`
}

type vector struct {
	Name          string            `json:"name"`
	Authorization []string          `json:"authorization"`
	Method        string            `json:"method"`
	Object        map[string]string `json:"object,omitzero"`
	Certificate   string            `json:"certificate,omitzero"`
	KeySet        string            `json:"keySet"`
	KeySetAge     int64             `json:"keySetAge,omitzero"`
	Reason        Reason            `json:"reason,omitzero"`
	Claims        jsontext.Value    `json:"claims,omitzero"`
}

func inVectors(connection tls.ConnectionState) bool {
	return len(connection.VerifiedChains) > 0 || len(connection.PeerCertificates) == 0
}

func vectorOf(t *testing.T, name string, a *tokencases.Attempt, reason Reason) vector {
	t.Helper()
	request := a.Request()
	made := vector{
		Name:          name,
		Authorization: request.Authorization,
		Method:        request.Method,
		Object:        a.Object,
		KeySet:        a.KeySet,
		KeySetAge:     int64(a.KeySetAge / time.Second),
		Reason:        reason,
	}
	if chains := a.Connection.VerifiedChains; len(chains) > 0 {
		switch leaf := chains[0][0].Raw; {
		case bytes.Equal(leaf, certificate):
			made.Certificate = "caller"
		case bytes.Equal(leaf, otherCertificate):
			made.Certificate = "other"
		default:
			t.Fatalf("%s: the certificate has no name", name)
		}
	}
	if reason == "" {
		known := map[string]any{}
		for _, claim := range []string{"iss", "aud", "sub", "tenant", "methods", "iat", "exp", "jti", "cnf", "only"} {
			if value, present := a.Claims[claim]; present {
				known[claim] = value
			}
		}
		made.Claims = jsontext.Value(jsonOf(t, known))
	}
	return made
}

func tableVectors(t *testing.T) vectorSet {
	t.Helper()
	file := vectorSet{
		Version:  vectorVersion,
		Issuer:   testIssuer,
		Audience: testAudience,
		Now:      testNow,

		Dimensions: testDimensions,
		Certificates: map[string]string{
			"caller":    syntax.EncodeBase64(certificate),
			"other":     syntax.EncodeBase64(otherCertificate),
			"authority": syntax.EncodeBase64(authority),
		},
		KeySets:     map[string]jsontext.Value{},
		KeySetTexts: keySetTexts(t),
	}
	for name, document := range keySetDocuments(t) {
		file.KeySets[name] = jsontext.Value(jsonOf(t, document))
	}
	cases := tokencases.Table(setup())
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		a := setup().Attempt(cases[name])
		if inVectors(a.Connection) {
			file.Cases = append(file.Cases, vectorOf(t, name, a, Reason(cases[name].Want)))
		}
	}
	return file
}

func TestUpdateVectors(t *testing.T) {
	if !*updateVectors {
		t.Skip(regenerateHint)
	}
	encoded, err := json.Marshal(tableVectors(t), json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(generatedFile, append(encoded, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readVectors(t *testing.T, path string) vectorSet {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file vectorSet
	if err := json.Unmarshal(data, &file, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	if file.Version != vectorVersion {
		t.Fatalf("%s has version %d", path, file.Version)
	}
	return file
}

func (s vectorSet) certificate(t *testing.T, name string) []byte {
	t.Helper()
	der, ok := syntax.DecodeBase64(s.Certificates[name])
	if !ok || len(der) == 0 {
		t.Fatalf("no certificate is named %q", name)
	}
	return der
}

func (s vectorSet) run(t *testing.T, v vector) {
	t.Helper()
	document, known := s.KeySets[v.KeySet]
	if text, asText := s.KeySetTexts[v.KeySet]; asText {
		if known {
			t.Fatalf("%s: two key sets are named %q", v.Name, v.KeySet)
		}
		document, known = jsontext.Value(text), true
	}
	if !known {
		t.Fatalf("%s: no key set is named %q", v.Name, v.KeySet)
	}
	now := time.Unix(s.Now, 0)
	keys, err := ParseKeySet(document, now.Add(-time.Duration(v.KeySetAge)*time.Second))
	if err != nil {
		keys = nil
	}
	request := Request{Authorization: v.Authorization, Method: v.Method}
	if v.Certificate != "" {
		chain := []*x509.Certificate{{Raw: s.certificate(t, v.Certificate)}, {Raw: s.certificate(t, "authority")}}
		request.Connection.VerifiedChains = [][]*x509.Certificate{chain}
	}
	verifier, err := NewVerifier(s.Issuer, s.Audience, s.Dimensions, &source{current: keys}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.Verify(t.Context(), request)
	if got := reasonOf(t, permitted(claims, err, v.Object)); got != v.Reason {
		t.Errorf("%s: got %q, want %q", v.Name, got, v.Reason)
		return
	}
	if (v.Reason == "") != (v.Claims != nil) {
		t.Errorf("%s: claims belong to an accepted case and to no other", v.Name)
		return
	}
	if v.Reason != "" {
		return
	}
	taken, err := payloadOf(claims)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canonical(t, []byte(jsonOf(t, taken))), canonical(t, v.Claims); got != want {
		t.Errorf("%s: claims %+v", v.Name, claims)
	}
}

func canonical(t *testing.T, object []byte) string {
	t.Helper()
	return jsonOf(t, members(t, object))
}

func TestVectorCertificatesChain(t *testing.T) {
	for _, path := range []string{generatedFile, signedOutside} {
		file := readVectors(t, path)
		issuer, err := x509.ParseCertificate(file.certificate(t, "authority"))
		if err != nil {
			t.Fatal(err)
		}
		for name := range file.Certificates {
			if name == "authority" {
				continue
			}
			leaf, err := x509.ParseCertificate(file.certificate(t, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := leaf.CheckSignatureFrom(issuer); err != nil {
				t.Errorf("%s: %s: %v", path, name, err)
			}
		}
	}
}

func claimsParts(authorization []string) []string {
	parts := make([]string, len(authorization))
	for i, value := range authorization {
		_, rest, _ := strings.Cut(value, ".")
		parts[i], _, _ = strings.Cut(rest, ".")
	}
	return parts
}

func withoutSignaturesAndKey(t *testing.T, file vectorSet) string {
	t.Helper()
	var set struct {
		Keys []struct {
			Public string `json:"pub"`
			ID     string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(file.KeySets["default"], &set); err != nil || len(set.Keys) != 1 {
		t.Fatal("the default key set does not hold the test key")
	}
	public, id := set.Keys[0].Public, set.Keys[0].ID
	file.Cases = slices.Clone(file.Cases)
	for i := range file.Cases {
		file.Cases[i].Authorization = claimsParts(file.Cases[i].Authorization)
	}
	replacer := strings.NewReplacer(public[:4]+`\n`+public[4:], "SPLIT KEY", public, "KEY", id, "ID")
	return replacer.Replace(jsonOf(t, file))
}

func TestVectors(t *testing.T) {
	generated, outside := readVectors(t, generatedFile), readVectors(t, signedOutside)
	names := map[string]bool{}
	for _, file := range []vectorSet{generated, outside} {
		for _, v := range file.Cases {
			if names[v.Name] {
				t.Errorf("%s: two cases have this name", v.Name)
			}
			names[v.Name] = true
			file.run(t, v)
		}
	}

	if !slices.ContainsFunc(outside.Cases, func(v vector) bool { return v.Reason == "" }) {
		t.Errorf("%s: no token signed outside Go is accepted", signedOutside)
	}

	table := withoutSignaturesAndKey(t, tableVectors(t))
	if withoutSignaturesAndKey(t, generated) != table {
		t.Errorf("%s differs from the table: %s", generatedFile, regenerateHint)
	}
	handMade, err := os.ReadFile(signedOutside)
	if err != nil {
		t.Fatal(err)
	}
	if digest := thumbprintOf(append([]byte(table), handMade...)); digest != vectorDigest {
		t.Errorf("the cases changed: raise vectorVersion, then set vectorDigest to %s", digest)
	}
}
