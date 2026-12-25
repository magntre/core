package conformance

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/certs"
	"github.com/magntre/core/token"
)

const coreHost = "core.example"

type playing struct {
	core     *core
	trust    authorities
	listener *bufconn.Listener
}

func (a *authority) caller(now time.Time) (tls.Certificate, error) {
	return create(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "caller"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, a, now)
}

func play(t *testing.T) playing {
	t.Helper()
	trust, err := newAuthorities(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	played, err := newCore(coreHost, trust, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(64 << 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- played.serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return playing{core: played, trust: trust, listener: listener}
}

func (p playing) dial(t *testing.T, certificates ...tls.Certificate) *grpc.ClientConn {
	t.Helper()
	config := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		RootCAs:          p.trust.core.pool(),
		ServerName:       coreHost,
		Certificates:     certificates,
	}
	connection, err := grpc.NewClient("passthrough:///core",
		grpc.WithTransportCredentials(credentials.NewTLS(config)),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return p.listener.DialContext(ctx)
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func TestCoreServesItsKeySetAndSaysWhenItWasFetched(t *testing.T) {
	p := play(t)
	select {
	case <-p.core.fetched():
		t.Fatal("fetched before anyone asked")
	default:
	}
	client := platformv1.NewKeyServiceClient(p.dial(t))
	want, err := token.EncodeKeySet(p.core.key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		response, err := client.GetKeys(t.Context(), &platformv1.GetKeysRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if response.GetJwks() != string(want) {
			t.Error("the key set is not that of the signing key")
		}
	}
	<-p.core.fetched()
}

func TestCoreRecordsWhatARegistrationPresented(t *testing.T) {
	secret := "Secret " + strings.Repeat("A", secretLength)
	foreign, err := newAuthority("another CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := foreign.caller(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		authorization []string
		certificates  []tls.Certificate
		want          registration
		code          codes.Code
	}{
		"nothing":                     {code: codes.Unauthenticated},
		"a secret":                    {authorization: []string{secret}, want: registration{secret: true}},
		"two secrets":                 {authorization: []string{secret, secret}, want: registration{malformed: true}, code: codes.Unauthenticated},
		"too short":                   {authorization: []string{secret[:len(secret)-1]}, want: registration{malformed: true}, code: codes.Unauthenticated},
		"too long":                    {authorization: []string{secret + "A"}, want: registration{malformed: true}, code: codes.Unauthenticated},
		"not base64":                  {authorization: []string{secret[:len(secret)-1] + "!"}, want: registration{malformed: true}, code: codes.Unauthenticated},
		"a certificate of another CA": {certificates: []tls.Certificate{certificate}, want: registration{certificate: true}},
		"both": {authorization: []string{secret}, certificates: []tls.Certificate{certificate},
			want: registration{secret: true, certificate: true}, code: codes.Unauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			p := play(t)
			ctx := t.Context()
			for _, value := range test.authorization {
				ctx = metadata.AppendToOutgoingContext(ctx, "authorization", value)
			}
			client := platformv1.NewRegistryServiceClient(p.dial(t, test.certificates...))
			_, err := client.Register(ctx, &platformv1.RegisterRequest{Target: "a-target"})
			if status.Code(err) != test.code {
				t.Fatalf("answered %v, want %v", status.Code(err), test.code)
			}
			made := p.core.registered()
			test.want.target = "a-target"
			if len(made) != 1 || made[0] != test.want {
				t.Errorf("recorded %+v, want %+v", made, test.want)
			}
		})
	}
}

func TestOnlyPublicCertificatesAreWritten(t *testing.T) {
	trust, err := newAuthorities(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := trust.write(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("%d files", len(entries))
	}
	for _, entry := range entries {
		text, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(text)
		if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
			t.Errorf("%s: not one certificate", entry.Name())
		}
	}
}

func TestCertificatesFollowTheProfile(t *testing.T) {
	trust, err := newAuthorities(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{coreHost, "192.0.2.1"} {
		server, err := trust.core.server(host, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := certs.CheckServerChain([]*x509.Certificate{server.Leaf, trust.core.certificate}); err != nil {
			t.Error(err)
		}
		if err := server.Leaf.VerifyHostname(host); err != nil {
			t.Error(err)
		}
	}
	caller, err := trust.callers.caller(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := certs.CheckCaller(caller.Leaf); err != nil {
		t.Error(err)
	}
}
