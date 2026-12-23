package tlsprofile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"google.golang.org/grpc/test/bufconn"

	"github.com/magntre/core/internal/certtest"
)

const (
	clientAuth = x509.ExtKeyUsageClientAuth
	serverAuth = x509.ExtKeyUsageServerAuth
)

type pki struct {
	serverRoot, callerRoot, server, caller certtest.Issued
}

func newPKI(t *testing.T) pki {
	t.Helper()
	serverRoot := certtest.Root(t, key(t))
	callerRoot := certtest.Root(t, key(t))
	return pki{
		serverRoot: serverRoot,
		callerRoot: callerRoot,
		server:     certtest.Leaf(t, key(t), serverRoot, serverAuth),
		caller:     certtest.Leaf(t, key(t), callerRoot, clientAuth),
	}
}

func key(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	return certtest.Key(t, mldsa.MLDSA87()).(*mldsa.PrivateKey)
}

func classical(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	generated, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return generated
}

func serverConfig(t *testing.T, p pki) *tls.Config {
	t.Helper()
	config, err := Server(p.server.TLS(), p.callerRoot.Pool())
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func clientConfig(p pki, presented *certtest.Issued) *tls.Config {
	config := &tls.Config{
		RootCAs:          p.serverRoot.Pool(),
		ServerName:       certtest.Host,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
	if presented != nil {
		certificate := presented.TLS()
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &certificate, nil
		}
	}
	return config
}

func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	listener := bufconn.Listen(64 << 10)
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Dial()
		if err != nil {
			return
		}
		defer raw.Close()
		connection := tls.Client(raw, client)
		if connection.Handshake() == nil {
			io.Copy(io.Discard, connection)
		}
	}()
	raw, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	connection := tls.Server(raw, server)
	err = connection.Handshake()
	state := connection.ConnectionState()
	raw.Close()
	<-done
	return state, err
}

func TestHandshake(t *testing.T) {
	p := newPKI(t)
	server := serverConfig(t, p)

	for name, presented := range map[string]*certtest.Issued{
		"without a certificate": nil,
		"with a certificate":    &p.caller,
	} {
		state, err := handshake(t, server, clientConfig(p, presented))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if state.Version != tls.VersionTLS13 || state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 || state.CurveID != tls.MLKEM1024 {
			t.Errorf("%s: negotiated %x, %x and %v", name, state.Version, state.CipherSuite, state.CurveID)
		}
		if (len(state.VerifiedChains) > 0) != (presented != nil) {
			t.Errorf("%s: %d verified chains", name, len(state.VerifiedChains))
		}
	}
}

func TestHandshakeWithoutAESHardware(t *testing.T) {
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHandshake$", "-test.v")
	command.Env = append(command.Environ(), "GODEBUG=cpu.aes=off", "GORACE=atexit_sleep_ms=0")
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestHandshake") {
		t.Fatalf("%v\n%s", err, output)
	}
}

func TestHandshakeInFIPSMode(t *testing.T) {
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRefusesFIPSSuites$", "-test.v")
	command.Env = append(command.Environ(), "GODEBUG=fips140=on", "GORACE=atexit_sleep_ms=0")
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestRefusesFIPSSuites") {
		t.Fatalf("%v\n%s", err, output)
	}
}

func TestRefusesFIPSSuites(t *testing.T) {
	if !fips140.Enabled() {
		t.Skip("TestHandshakeInFIPSMode runs this in FIPS 140-3 mode")
	}
	p := newPKI(t)

	_, err := handshake(t, serverConfig(t, p), clientConfig(p, nil))

	if err == nil || !strings.Contains(err.Error(), "is not on TLS_AES_256_GCM_SHA384") {
		t.Errorf("%v", err)
	}
}

func TestHandshakeRefuses(t *testing.T) {
	p := newPKI(t)
	server := serverConfig(t, p)
	smallerRoot := certtest.Root(t, certtest.Key(t, mldsa.MLDSA65()))
	underSmallerRoot := certtest.Intermediate(t, key(t), smallerRoot)
	smallerCallers, err := Server(p.server.TLS(), smallerRoot.Pool())
	if err != nil {
		t.Fatal(err)
	}
	present := func(leaf certtest.Issued) *tls.Config { return clientConfig(p, &leaf) }
	changed := func(change func(*tls.Config)) *tls.Config {
		config := clientConfig(p, nil)
		change(config)
		return config
	}

	for name, test := range map[string]struct {
		server *tls.Config
		client *tls.Config
		want   string
	}{
		"a classical group": {server, changed(func(c *tls.Config) {
			c.CurvePreferences = []tls.CurveID{tls.X25519, tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}
		}), "key exchanges"},
		"TLS 1.2": {server, changed(func(c *tls.Config) {
			c.MaxVersion = tls.VersionTLS12
		}), "unsupported versions"},
		"a classical key": {
			server, present(certtest.Leaf(t, classical(t), p.callerRoot, clientAuth)), "not ML-DSA-87",
		},
		"an ML-DSA-65 key": {
			server, present(certtest.Leaf(t, certtest.Key(t, mldsa.MLDSA65()), p.callerRoot, clientAuth)), "not ML-DSA-87",
		},
		"an ML-DSA-65 root": {
			smallerCallers, present(certtest.Leaf(t, key(t), underSmallerRoot, clientAuth)), "ML-DSA-87",
		},
		"a certificate for servers": {
			server, present(certtest.Leaf(t, key(t), p.callerRoot, serverAuth)), "key usage",
		},
		"a certificate for both": {
			server, present(certtest.Leaf(t, key(t), p.callerRoot, clientAuth, serverAuth)), "client authentication and no other",
		},
		"another CA": {
			server, present(certtest.Leaf(t, key(t), p.serverRoot, clientAuth)), "unknown authority",
		},
	} {
		if _, err := handshake(t, test.server, test.client); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNoResumption(t *testing.T) {
	p := newPKI(t)
	server := serverConfig(t, p)
	client := clientConfig(p, nil)
	client.ClientSessionCache = tls.NewLRUClientSessionCache(1)

	for range 2 {
		state, err := handshake(t, server, client)
		if err != nil {
			t.Fatal(err)
		}
		if state.DidResume {
			t.Fatal("the session was resumed")
		}
	}
}

func TestVerifyCaller(t *testing.T) {
	p := newPKI(t)
	verify := serverConfig(t, p).VerifyConnection
	negotiated := func(change func(*tls.ConnectionState)) tls.ConnectionState {
		state := tls.ConnectionState{CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.MLKEM1024}
		change(&state)
		return state
	}

	for name, test := range map[string]struct {
		state    tls.ConnectionState
		accepted bool
	}{
		"no certificate": {negotiated(func(*tls.ConnectionState) {}), true},
		"AES-128": {negotiated(func(s *tls.ConnectionState) {
			s.CipherSuite = tls.TLS_AES_128_GCM_SHA256
		}), false},
		"another group": {negotiated(func(s *tls.ConnectionState) {
			s.CurveID = tls.X25519MLKEM768
		}), false},
		"a certificate with no verified chain": {negotiated(func(s *tls.ConnectionState) {
			s.PeerCertificates = []*x509.Certificate{p.caller.Certificate}
		}), false},
	} {
		if err := verify(test.state); (err == nil) != test.accepted {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestServerRefuses(t *testing.T) {
	p := newPKI(t)
	callers := p.callerRoot.Pool()
	leaf := func(usages ...x509.ExtKeyUsage) tls.Certificate {
		return certtest.Leaf(t, key(t), p.serverRoot, usages...).TLS()
	}

	for name, test := range map[string]struct {
		certificate tls.Certificate
		callers     *x509.CertPool
		want        string
	}{
		"no CA of callers": {p.server.TLS(), nil, "CA of caller certificates"},
		"no certificate":   {tls.Certificate{}, callers, "there is no certificate"},
		"not a certificate": {
			tls.Certificate{Certificate: [][]byte{[]byte("text")}}, callers, "x509",
		},
		"a classical key": {
			certtest.Leaf(t, classical(t), p.serverRoot, serverAuth).TLS(), callers, "not ML-DSA-87",
		},
		"a CA":                      {p.serverRoot.TLS(), callers, "a CA certificate"},
		"no usage":                  {leaf(), callers, "server authentication and no other"},
		"a certificate for clients": {leaf(clientAuth), callers, "server authentication and no other"},
		"a certificate for both":    {leaf(serverAuth, clientAuth), callers, "server authentication and no other"},
	} {
		if _, err := Server(test.certificate, test.callers); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
