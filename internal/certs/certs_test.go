package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/magntre/core/internal/syntax"
)

func mldsaKey(t *testing.T, parameters mldsa.Parameters) crypto.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func issue(t *testing.T, subject, issuer crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, subject.Public(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestCheckChain(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := mldsaKey(t, mldsa.MLDSA87())
	authority := mldsaKey(t, mldsa.MLDSA87())
	smaller := mldsaKey(t, mldsa.MLDSA65())
	leaf := issue(t, key, authority)
	root := issue(t, authority, authority)

	for name, test := range map[string]struct {
		chain []*x509.Certificate
		want  bool
	}{
		"leaf and root":           {[]*x509.Certificate{leaf, root}, true},
		"nothing":                 {nil, false},
		"an ML-DSA-65 key":        {[]*x509.Certificate{issue(t, smaller, authority), root}, false},
		"a classical key":         {[]*x509.Certificate{issue(t, ecdsaKey, authority), root}, false},
		"signed by ML-DSA-65":     {[]*x509.Certificate{issue(t, key, smaller), root}, false},
		"signed by a classical":   {[]*x509.Certificate{issue(t, key, ecdsaKey), root}, false},
		"a root with another key": {[]*x509.Certificate{leaf, issue(t, smaller, authority)}, false},
		"a root signed otherwise": {[]*x509.Certificate{leaf, issue(t, authority, smaller)}, false},
	} {
		if err := CheckChain(test.chain); (err == nil) != test.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckCallerChain(t *testing.T) {
	key := mldsaKey(t, mldsa.MLDSA87())
	authority := mldsaKey(t, mldsa.MLDSA87())
	smaller := mldsaKey(t, mldsa.MLDSA65())
	leaf := issue(t, key, authority)
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	root := issue(t, authority, authority)
	weak := issue(t, smaller, authority)
	weakLeaf := issue(t, smaller, authority)
	weakLeaf.ExtKeyUsage = leaf.ExtKeyUsage

	for name, test := range map[string]struct {
		chain    []*x509.Certificate
		position int
		accepted bool
	}{
		"a caller's chain":       {[]*x509.Certificate{leaf, root}, 0, true},
		"nothing":                {nil, 0, false},
		"a leaf with no usage":   {[]*x509.Certificate{issue(t, key, authority), root}, 0, false},
		"a weak second":          {[]*x509.Certificate{leaf, weak, root}, 1, false},
		"a weak third":           {[]*x509.Certificate{leaf, root, weak}, 2, false},
		"a weak leaf and a root": {[]*x509.Certificate{weakLeaf, root}, 0, false},
	} {
		position, err := CheckCallerChain(test.chain)
		if (err == nil) != test.accepted || position != test.position {
			t.Errorf("%s: position %d, %v", name, position, err)
		}
	}
}

func TestCheckCaller(t *testing.T) {
	client, server := x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth

	for name, test := range map[string]struct {
		leaf x509.Certificate
		want bool
	}{
		"client authentication": {x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{client}}, true},
		"a CA":                  {x509.Certificate{IsCA: true, ExtKeyUsage: []x509.ExtKeyUsage{client}}, false},
		"no usage":              {x509.Certificate{}, false},
		"server authentication": {x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{server}}, false},
		"both":                  {x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{client, server}}, false},
		"any usage":             {x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}, false},
		"an unknown usage beside it": {x509.Certificate{
			ExtKeyUsage:        []x509.ExtKeyUsage{client},
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3}},
		}, false},
	} {
		if err := CheckCaller(&test.leaf); (err == nil) != test.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVerifiedThumbprint(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf")}
	root := &x509.Certificate{Raw: []byte("root")}

	for name, test := range map[string]struct {
		connection tls.ConnectionState
		want       string
	}{
		"a verified chain": {tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, root}}}, syntax.SHA384(leaf.Raw)},
		"nothing":          {tls.ConnectionState{}, ""},
		"an empty chain":   {tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}, ""},
		"not verified":     {tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, ""},
	} {
		if got := VerifiedThumbprint(test.connection); got != test.want {
			t.Errorf("%s: VerifiedThumbprint = %q, want %q", name, got, test.want)
		}
	}
}
