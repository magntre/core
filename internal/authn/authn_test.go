package authn

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/magntre/core/internal/certs"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/syntax"
)

var now = time.Date(2030, time.June, 1, 12, 0, 0, 0, time.UTC)

type window struct {
	from, to time.Time
}

func around(days int) window {
	span := time.Duration(days) * 24 * time.Hour
	return window{now.Add(-span), now.Add(span)}
}

var past = window{now.AddDate(0, 0, -3), now.AddDate(0, 0, -2)}

type issued struct {
	certificate *x509.Certificate
	key         crypto.Signer
}

func key(t *testing.T, parameters mldsa.Parameters) crypto.Signer {
	t.Helper()
	generated, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	return generated
}

func issue(t *testing.T, template *x509.Certificate, subject crypto.Signer, issuer *issued) issued {
	t.Helper()
	parent, signer := template, subject
	if issuer != nil {
		parent, signer = issuer.certificate, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, subject.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{certificate, subject}
}

func authority(t *testing.T, name string, valid window, issuer *issued) issued {
	t.Helper()
	return authorityWith(t, mldsa.MLDSA87(), name, valid, issuer)
}

func authorityWith(t *testing.T, parameters mldsa.Parameters, name string, valid window, issuer *issued) issued {
	t.Helper()
	return issue(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             valid.from,
		NotAfter:              valid.to,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, key(t, parameters), issuer)
}

func leaf(t *testing.T, usage x509.ExtKeyUsage, valid window, subject crypto.Signer, issuer issued) issued {
	t.Helper()
	return issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf"},
		DNSNames:     []string{"core.example"},
		NotBefore:    valid.from,
		NotAfter:     valid.to,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}, subject, &issuer)
}

func chain(t *testing.T, leafValid, intermediateValid, rootValid window) []*x509.Certificate {
	t.Helper()
	root := authority(t, "root", rootValid, nil)
	intermediate := authority(t, "intermediate", intermediateValid, &root)
	caller := leaf(t, x509.ExtKeyUsageClientAuth, leafValid, key(t, mldsa.MLDSA87()), intermediate)
	return []*x509.Certificate{caller.certificate, intermediate.certificate, root.certificate}
}

func underASmallerRoot(t *testing.T) []*x509.Certificate {
	t.Helper()
	root := authorityWith(t, mldsa.MLDSA65(), "smaller root", around(30), nil)
	intermediate := authority(t, "intermediate", around(20), &root)
	caller := leaf(t, x509.ExtKeyUsageClientAuth, around(10), key(t, mldsa.MLDSA87()), intermediate)
	return []*x509.Certificate{caller.certificate, intermediate.certificate, root.certificate}
}

var withoutCertificate = tls.ConnectionState{HandshakeComplete: true}

func presenting(chains ...[]*x509.Certificate) tls.ConnectionState {
	return tls.ConnectionState{HandshakeComplete: true, PeerCertificates: chains[0][:1], VerifiedChains: chains}
}

var secret = syntax.EncodeBase64(make([]byte, 32))

func fixed(at time.Time) func() time.Time {
	return func() time.Time { return at }
}

func authenticator(t *testing.T, clock func() time.Time, thumbprints ...string) *Authenticator {
	t.Helper()
	if len(thumbprints) == 0 {
		thumbprints = []string{syntax.SHA384([]byte("nobody's certificate"))}
	}
	loaded, err := policy.Parse(fmt.Appendf(nil, `{"issuer": "core.example", "targets": [], "callers": [
		{"name": "by-certificate", "certificates": ["%s"]},
		{"name": "by-secret", "secrets": ["%s"]}
	]}`, strings.Join(thumbprints, `", "`), syntax.SHA384([]byte(secret))))
	if err != nil {
		t.Fatal(err)
	}
	made, err := New(loaded, clock)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func refusalOf(t *testing.T, name string, identity Identity, err error) *Refusal {
	t.Helper()
	refusal, ok := errors.AsType[*Refusal](err)
	if !ok || identity != (Identity{}) {
		t.Fatalf("%s: Authenticate = %+v, %v, want a refusal and no identity", name, identity, err)
	}
	return refusal
}

func TestAuthenticatesACertificate(t *testing.T) {
	first := chain(t, around(10), around(20), around(30))
	second := chain(t, around(10), around(20), around(30))
	root := authority(t, "root", around(30), nil)
	direct := []*x509.Certificate{
		leaf(t, x509.ExtKeyUsageClientAuth, around(10), key(t, mldsa.MLDSA87()), root).certificate,
		root.certificate,
	}
	expired := []*x509.Certificate{first[0], chain(t, around(10), past, around(30))[1]}
	listed := authenticator(t, fixed(now), certs.Thumbprint(first[0]), certs.Thumbprint(second[0]), certs.Thumbprint(direct[0]))

	for name, connection := range map[string]tls.ConnectionState{
		"through an intermediate": presenting(first),
		"without an intermediate": presenting(direct),
		"a second certificate":    presenting(second),
		"a second chain":          presenting(expired, first),
		"after an empty chain":    {HandshakeComplete: true, PeerCertificates: first[:1], VerifiedChains: [][]*x509.Certificate{{}, first}},
	} {
		identity, err := listed.Authenticate(connection, nil)

		if err != nil || identity.Caller.Name() != "by-certificate" || identity.CertificateThumbprint != certs.Thumbprint(connection.PeerCertificates[0]) ||
			!identity.CertificateNotAfter.Equal(connection.PeerCertificates[0].NotAfter) {
			t.Errorf("%s: Authenticate = %+v, %v", name, identity, err)
		}
	}
}

func TestAuthenticatesASecret(t *testing.T) {
	identity, err := authenticator(t, fixed(now)).Authenticate(withoutCertificate, []string{"Secret " + secret})

	if err != nil || identity.Caller.Name() != "by-secret" || identity.CertificateThumbprint != "" {
		t.Errorf("Authenticate = %+v, %v", identity, err)
	}
}

func TestRefusesASecret(t *testing.T) {
	unlisted := syntax.EncodeBase64([]byte(strings.Repeat("u", 32)))
	listed := authenticator(t, fixed(now))

	for name, test := range map[string]struct {
		authorization []string
		want          Reason
	}{
		"nothing":          {nil, ReasonNoCredential},
		"an empty entry":   {[]string{""}, ReasonMalformedAuthorization},
		"two entries":      {[]string{"Secret " + secret, "Secret " + secret}, ReasonMalformedAuthorization},
		"lowercase":        {[]string{"secret " + secret}, ReasonMalformedAuthorization},
		"another scheme":   {[]string{"Bearer " + secret}, ReasonMalformedAuthorization},
		"no scheme":        {[]string{secret}, ReasonMalformedAuthorization},
		"two spaces":       {[]string{"Secret  " + secret}, ReasonMalformedAuthorization},
		"too short":        {[]string{"Secret " + secret[1:]}, ReasonMalformedAuthorization},
		"not a listed one": {[]string{"Secret " + unlisted}, ReasonUnknownSecret},
	} {
		identity, err := listed.Authenticate(withoutCertificate, test.authorization)

		refusal := refusalOf(t, name, identity, err)
		if refusal.Reason != test.want {
			t.Errorf("%s: %s, want %s", name, refusal.Reason, test.want)
		}
		for _, presented := range []string{secret[1:], unlisted} {
			if strings.Contains(err.Error(), presented) {
				t.Errorf("%s: the error repeats a secret", name)
			}
		}
	}
}

func TestRefusesACertificate(t *testing.T) {
	good := chain(t, around(10), around(20), around(30))
	root := authority(t, "root", around(30), nil)
	serverOnly := leaf(t, x509.ExtKeyUsageServerAuth, around(10), key(t, mldsa.MLDSA87()), root)
	smaller := leaf(t, x509.ExtKeyUsageClientAuth, around(10), key(t, mldsa.MLDSA65()), root)
	expired := []*x509.Certificate{good[0], chain(t, around(10), past, around(30))[1]}
	ofServers := []*x509.Certificate{serverOnly.certificate, root.certificate}
	weakAbove := underASmallerRoot(t)

	for name, test := range map[string]struct {
		connection    tls.ConnectionState
		authorization []string
		listed        *x509.Certificate
		want          Reason
	}{
		"with a secret":          {presenting(good), []string{"Secret " + secret}, good[0], ReasonBothCredentials},
		"with an empty entry":    {presenting(good), []string{""}, good[0], ReasonBothCredentials},
		"not verified":           {tls.ConnectionState{HandshakeComplete: true, PeerCertificates: good[:1]}, nil, good[0], ReasonUnverifiedCertificate},
		"only empty chains":      {tls.ConnectionState{HandshakeComplete: true, PeerCertificates: good[:1], VerifiedChains: [][]*x509.Certificate{{}}}, nil, good[0], ReasonUnverifiedCertificate},
		"no handshake":           {tls.ConnectionState{PeerCertificates: good[:1], VerifiedChains: [][]*x509.Certificate{good}}, nil, good[0], ReasonNoHandshake},
		"no TLS, with a secret":  {tls.ConnectionState{}, []string{"Secret " + secret}, good[0], ReasonNoHandshake},
		"not listed":             {presenting(good), nil, serverOnly.certificate, ReasonUnknownCertificate},
		"only its root listed":   {presenting(good), nil, good[2], ReasonUnknownCertificate},
		"for servers":            {presenting(ofServers), nil, serverOnly.certificate, ReasonCertificateRules},
		"an ML-DSA-65 key":       {presenting([]*x509.Certificate{smaller.certificate, root.certificate}), nil, smaller.certificate, ReasonCertificateRules},
		"a weak root":            {presenting(weakAbove), nil, weakAbove[0], ReasonCertificateRules},
		"two chains, both wrong": {presenting(expired, []*x509.Certificate{good[0], smaller.certificate}), nil, good[0], ReasonCertificateExpired},
	} {
		identity, err := authenticator(t, fixed(now), certs.Thumbprint(test.listed)).Authenticate(test.connection, test.authorization)

		if refusal := refusalOf(t, name, identity, err); refusal.Reason != test.want {
			t.Errorf("%s: %s, want %s", name, refusal.Reason, test.want)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error repeats the secret", name)
		}
	}
}

func TestARuleRefusalNamesItsCertificate(t *testing.T) {
	weakAbove := underASmallerRoot(t)

	identity, err := authenticator(t, fixed(now), certs.Thumbprint(weakAbove[0])).Authenticate(presenting(weakAbove), nil)

	if refusal := refusalOf(t, "a weak intermediate", identity, err); refusal.Position != 1 {
		t.Errorf("chain[%d], want chain[1]: %v", refusal.Position, err)
	}
}

func TestNewRefusesAMissingDependency(t *testing.T) {
	for name, build := range map[string]func() (*Authenticator, error){
		"no directory": func() (*Authenticator, error) { return New(nil, time.Now) },
		"no clock":     func() (*Authenticator, error) { return New(&policy.Policy{}, nil) },
	} {
		if made, err := build(); err == nil || made != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestChecksTheDatesOfEveryCertificateOfTheChain(t *testing.T) {
	narrow, wide := around(1), around(30)

	for position, made := range [][]*x509.Certificate{
		chain(t, narrow, wide, wide),
		chain(t, wide, narrow, wide),
		chain(t, wide, wide, narrow),
	} {
		for name, test := range map[string]struct {
			at     time.Time
			want   Reason
			beyond time.Time
		}{
			"before the first moment": {narrow.from.Add(-time.Second), ReasonCertificateNotYetValid, narrow.from},
			"the first moment":        {at: narrow.from},
			"the last moment":         {at: narrow.to},
			"after the last moment":   {narrow.to.Add(time.Second), ReasonCertificateExpired, narrow.to},
		} {
			identity, err := authenticator(t, fixed(test.at), certs.Thumbprint(made[0])).Authenticate(presenting(made), nil)

			if test.want == "" {
				if err != nil {
					t.Errorf("certificate %d, %s: %v", position, name, err)
				}
				continue
			}
			refusal := refusalOf(t, name, identity, err)
			if refusal.Reason != test.want || refusal.Position != position || !refusal.Date.Equal(test.beyond) {
				t.Errorf("certificate %d, %s: %v", position, name, err)
			}
		}
	}
}

func TestARefusalNamesWhatAnOperatorNeeds(t *testing.T) {
	for _, test := range []struct {
		chain []*x509.Certificate
		want  string
	}{
		{chain(t, around(10), past, around(30)), "CERTIFICATE_EXPIRED, caller certificate %s, chain[1], 2030-05-30T12:00:00Z"},
		{underASmallerRoot(t), "CERTIFICATE_RULES, caller certificate %s, chain[1]: the certificate is not signed with ML-DSA-87"},
	} {
		_, err := authenticator(t, fixed(now)).Authenticate(presenting(test.chain), nil)

		if want := fmt.Sprintf(test.want, certs.Thumbprint(test.chain[0])); err == nil || err.Error() != want {
			t.Errorf("Authenticate = %v, want %s", err, want)
		}
	}
}

func TestAHandshakeFillsTheStateThatIsAuthenticated(t *testing.T) {
	callers := authority(t, "callers", around(30), nil)
	intermediate := authority(t, "intermediate", around(20), &callers)
	caller := leaf(t, x509.ExtKeyUsageClientAuth, around(10), key(t, mldsa.MLDSA87()), intermediate)
	servers := authority(t, "servers", around(30), nil)
	server := leaf(t, x509.ExtKeyUsageServerAuth, around(10), key(t, mldsa.MLDSA87()), servers)
	trusting := func(trusted issued) *x509.CertPool {
		pool := x509.NewCertPool()
		pool.AddCert(trusted.certificate)
		return pool
	}
	clock := func() time.Time { return now }
	serverEnd, callerEnd := net.Pipe()
	defer serverEnd.Close()
	defer callerEnd.Close()
	accepting := tls.Server(serverEnd, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{{Certificate: [][]byte{server.certificate.Raw}, PrivateKey: server.key}},
		ClientAuth:             tls.VerifyClientCertIfGiven,
		ClientCAs:              trusting(callers),
		SessionTicketsDisabled: true,
		Time:                   clock,
	})
	calling := tls.Client(callerEnd, &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "core.example",
		RootCAs:    trusting(servers),
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{caller.certificate.Raw, intermediate.certificate.Raw},
			PrivateKey:  caller.key,
		}},
		Time: clock,
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	called := make(chan error, 1)
	go func() { called <- calling.HandshakeContext(ctx) }()
	if err := accepting.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-called; err != nil {
		t.Fatal(err)
	}

	at := now
	listed := authenticator(t, func() time.Time { return at }, certs.Thumbprint(caller.certificate))
	identity, err := listed.Authenticate(accepting.ConnectionState(), nil)

	if err != nil || identity.Caller.Name() != "by-certificate" {
		t.Errorf("Authenticate = %+v, %v", identity, err)
	}

	at = now.AddDate(0, 0, 11)
	identity, err = listed.Authenticate(accepting.ConnectionState(), nil)

	if refusal := refusalOf(t, "outlived", identity, err); refusal.Reason != ReasonCertificateExpired {
		t.Errorf("the connection outlived its certificate: %v", err)
	}
}
