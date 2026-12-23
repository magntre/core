package server

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/grpclog"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/certs"
	"github.com/magntre/core/internal/certtest"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/tlsprofile"
	"github.com/magntre/core/token"
)

const (
	granted = "/example.records.v1.RecordService/Get"
	other   = "/example.records.v1.RecordService/Delete"
)

type buffer struct {
	mutex   sync.Mutex
	written bytes.Buffer
}

func (b *buffer) Write(data []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.written.Write(data)
}

func (b *buffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.written.String()
}

var libraryLog buffer

func TestMain(m *testing.M) {
	grpclog.SetLoggerV2(grpclog.NewLoggerV2(&libraryLog, &libraryLog, &libraryLog))
	os.Exit(m.Run())
}

type keys struct{ set *token.KeySet }

func (k keys) Current() *token.KeySet                { return k.set }
func (k keys) Refresh(context.Context) *token.KeySet { return k.set }

type harness struct {
	serverRoot, caller certtest.Issued
	secret             string
	listener           *bufconn.Listener
	serving            *Server
	targets            *registry.Registry
	logs               buffer
	stop               func() error
}

func parts(t *testing.T, thumbprint, digest string) (*authn.Authenticator, *mint.Minter, *registry.Registry, *mldsa.PublicKey) {
	t.Helper()
	grant := func(target, tenant, scope string) map[string]any {
		return map[string]any{"target": target, "tenants": []string{tenant}, "scopes": []string{scope}}
	}
	declare := func(name, address, registrar string) map[string]any {
		return map[string]any{"name": name, "address": address, "registeredBy": registrar, "scopes": []string{"reading", "removing"}}
	}
	shared := grant("records", "tenant-a", "reading")
	configuration, err := json.Marshal(map[string]any{
		"issuer": "core.example",
		"targets": []any{
			declare("records", "records.internal:8443", "binder"),
			declare("archive", "[::1]:443", "importer"),
			declare("vault", "vault.internal:8443", "importer"),
		},
		"callers": []any{
			map[string]any{"name": "binder", "certificates": []string{thumbprint}, "grants": []any{shared, grant("records", "tenant-b", "removing")}},
			map[string]any{"name": "importer", "secrets": []string{digest}, "grants": []any{shared, grant("archive", "tenant-c", "reading")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, configuration, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	signingKey := certtest.Key(t, mldsa.MLDSA87())
	signer, err := token.NewSigner(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := authn.New(loaded, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	targets := registry.New(loaded.Declarations())
	minter, err := mint.New(loaded.Issuer(), signer, targets, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return authenticator, minter, targets, signingKey.Public().(*mldsa.PublicKey)
}

func start(t *testing.T) *harness {
	t.Helper()
	h := startUnregistered(t)
	for target, registrar := range map[string]string{"records": "binder", "archive": "importer"} {
		scopes := []registry.Scope{{Name: "reading", Methods: []string{granted}}, {Name: "removing", Methods: []string{other}}}
		if _, err := h.targets.Register(registrar, target, scopes, nil); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func startUnregistered(t *testing.T) *harness {
	t.Helper()
	serverRoot := certtest.Root(t, certtest.Key(t, mldsa.MLDSA87()))
	callerRoot := certtest.Root(t, certtest.Key(t, mldsa.MLDSA87()))
	leaf := certtest.Leaf(t, certtest.Key(t, mldsa.MLDSA87()), serverRoot, x509.ExtKeyUsageServerAuth)
	h := &harness{
		serverRoot: serverRoot,
		caller:     certtest.Leaf(t, certtest.Key(t, mldsa.MLDSA87()), callerRoot, x509.ExtKeyUsageClientAuth),
		listener:   bufconn.Listen(64 << 10),
	}
	random := make([]byte, 32)
	rand.Read(random)
	h.secret = syntax.EncodeBase64(random)
	digest, err := policy.SecretDigest(h.secret)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, minter, targets, public := parts(t, certs.Thumbprint(h.caller.Certificate), digest)
	set, err := token.EncodeKeySet(public)
	if err != nil {
		t.Fatal(err)
	}
	config, err := tlsprofile.Server(leaf.TLS(), callerRoot.Pool())
	if err != nil {
		t.Fatal(err)
	}
	report, err := NewReporter(slog.New(slog.NewJSONHandler(&h.logs, nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	settings := Settings{TLS: config, KeySet: set, KeyIDs: []string{token.KeyID(public)}, Drain: 50 * time.Millisecond}
	serving, err := New(settings, authenticator, minter, targets, report)
	if err != nil {
		t.Fatal(err)
	}
	h.serving, h.targets = serving, targets
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serving.Serve(ctx, h.listener) }()
	h.stop = sync.OnceValue(func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			return context.DeadlineExceeded
		}
	})
	t.Cleanup(func() {
		if err := h.stop(); err != nil {
			t.Error(err)
		}
	})
	return h
}

func (h *harness) clientTLS(certificate bool) *tls.Config {
	config := &tls.Config{RootCAs: h.serverRoot.Pool(), ServerName: certtest.Host, CurvePreferences: []tls.CurveID{tls.MLKEM1024}}
	if certificate {
		presented := h.caller.TLS()
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &presented, nil }
	}
	return config
}

func (h *harness) dial(t *testing.T, config *tls.Config) *grpc.ClientConn {
	t.Helper()
	connection, err := grpc.NewClient("passthrough:///core",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return h.listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(credentials.NewTLS(config)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	return connection
}

func (h *harness) withSecret(t *testing.T) context.Context {
	return metadata.AppendToOutgoingContext(t.Context(), "authorization", "Secret "+h.secret)
}

func asked() *platformv1.MintRequest {
	return &platformv1.MintRequest{Target: "records", Tenant: "tenant-a", Methods: []string{granted}}
}

func TestBothKindsOfCallerMint(t *testing.T) {
	h := start(t)
	bound, unbound := h.dial(t, h.clientTLS(true)), h.dial(t, h.clientTLS(false))

	published, err := platformv1.NewKeyServiceClient(unbound).GetKeys(t.Context(), &platformv1.GetKeysRequest{})
	if err != nil {
		t.Fatal(err)
	}
	set, err := token.ParseKeySet([]byte(published.GetJwks()), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := token.NewVerifier("core.example", "records", nil, keys{set}, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	var secretsAndTokens []string
	for name, test := range map[string]struct {
		connection *grpc.ClientConn
		ctx        context.Context
		subject    string
		lifetime   int64
		peer       tls.ConnectionState
	}{
		"certificate": {bound, t.Context(), "binder", 300, tls.ConnectionState{
			HandshakeComplete: true,
			PeerCertificates:  []*x509.Certificate{h.caller.Certificate},
			VerifiedChains:    [][]*x509.Certificate{{h.caller.Certificate}},
		}},
		"secret": {unbound, h.withSecret(t), "importer", 60, tls.ConnectionState{}},
	} {
		answer, err := platformv1.NewTokenServiceClient(test.connection).Mint(test.ctx, asked())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		claims, err := verifier.Verify(t.Context(), token.Request{
			Authorization: []string{"Bearer " + answer.GetToken()}, Method: granted, Connection: test.peer,
		})
		if err != nil || claims.Subject != test.subject || answer.GetExpiresIn() != test.lifetime {
			t.Errorf("%s: subject %q, lifetime %d, %v", name, claims.Subject, answer.GetExpiresIn(), err)
		}
		secretsAndTokens = append(secretsAndTokens, strings.Split(answer.GetToken(), ".")...)
	}

	anotherScheme := metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+h.secret)
	if _, err := platformv1.NewTokenServiceClient(unbound).Mint(anotherScheme, asked()); status.Code(err) != codes.Unauthenticated {
		t.Errorf("a secret sent under another word: %v", err)
	}
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}

	logs := h.logs.String()
	for _, want := range []string{`"msg":"serving"`, `"msg":"token minted"`, `"caller":"binder"`, `"certificateExpires"`, `"reason":"MALFORMED_AUTHORIZATION"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("no %s in %s", want, logs)
		}
	}
	for _, hidden := range append(secretsAndTokens, h.secret[:16], h.secret[len(h.secret)-16:]) {
		if strings.Contains(logs, hidden) || strings.Contains(libraryLog.String(), hidden) {
			t.Errorf("a log holds part of a secret or a token: %q", hidden)
		}
	}
}

func TestRefusals(t *testing.T) {
	h := start(t)
	plain := h.dial(t, h.clientTLS(false))
	client := platformv1.NewTokenServiceClient(plain)

	for name, test := range map[string]struct {
		change func(*platformv1.MintRequest)
		want   codes.Code
	}{
		"a target not granted": {func(r *platformv1.MintRequest) { r.Target = "elsewhere" }, codes.PermissionDenied},
		"a tenant not granted": {func(r *platformv1.MintRequest) { r.Tenant = "tenant-b" }, codes.PermissionDenied},
		"a method not granted": {func(r *platformv1.MintRequest) { r.Methods = []string{other} }, codes.PermissionDenied},
		"no method":            {func(r *platformv1.MintRequest) { r.Methods = nil }, codes.InvalidArgument},
		"as large as may be": {func(r *platformv1.MintRequest) {
			*r = platformv1.MintRequest{Target: strings.Repeat("a", maxRequestBytes-3)}
		}, codes.InvalidArgument},
		"one byte too large": {func(r *platformv1.MintRequest) {
			*r = platformv1.MintRequest{Target: strings.Repeat("a", maxRequestBytes-2)}
		}, codes.ResourceExhausted},
	} {
		request := asked()
		test.change(request)

		_, err := client.Mint(h.withSecret(t), request)

		if status.Code(err) != test.want {
			t.Errorf("%s: %v", name, err)
		}
	}

	_, err := client.Mint(t.Context(), asked())
	if status.Code(err) != codes.Unauthenticated || status.Convert(err).Message() != "the credential is refused" {
		t.Errorf("Mint without a credential: %v", err)
	}
	unlisted := metadata.AppendToOutgoingContext(t.Context(), "authorization", "Secret "+strings.Repeat("A", 43))
	if answer, err := client.Mint(unlisted, asked()); status.Code(err) != codes.Unauthenticated || answer.GetToken() != "" {
		t.Errorf("Mint with a secret that is not listed: %v", err)
	}
	long := metadata.AppendToOutgoingContext(t.Context(), "padding", strings.Repeat("a", maxHeaderBytes+1))
	if _, err := platformv1.NewKeyServiceClient(plain).GetKeys(long, &platformv1.GetKeysRequest{}); err == nil {
		t.Error("headers over the limit were accepted")
	}
}

func TestEachCallerIsListedItsOwnGrants(t *testing.T) {
	h := start(t)
	bound, unbound := h.dial(t, h.clientTLS(true)), h.dial(t, h.clientTLS(false))
	grant := func(tenant, method string) *platformv1.Grant {
		return &platformv1.Grant{Tenants: []string{tenant}, Methods: []string{method}}
	}
	records := func(grants ...*platformv1.Grant) *platformv1.Target {
		return &platformv1.Target{Name: "records", Address: "records.internal:8443", Grants: grants}
	}

	for name, test := range map[string]struct {
		connection *grpc.ClientConn
		ctx        context.Context
		want       []*platformv1.Target
	}{
		"binder": {bound, t.Context(), []*platformv1.Target{
			records(grant("tenant-a", granted), grant("tenant-b", other)),
		}},
		"importer": {unbound, h.withSecret(t), []*platformv1.Target{
			records(grant("tenant-a", granted)),
			{Name: "archive", Address: "[::1]:443", Grants: []*platformv1.Grant{grant("tenant-c", granted)}},
		}},
	} {
		answer, err := platformv1.NewRegistryServiceClient(test.connection).List(test.ctx, &platformv1.ListRequest{})
		if err != nil || !proto.Equal(answer, &platformv1.ListResponse{Targets: test.want}) {
			t.Errorf("%s: %v, %v", name, answer, err)
		}
	}
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}

	listed := map[any]map[string]any{}
	for line := range strings.Lines(h.logs.String()) {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["msg"] == "registry listed" {
			delete(entry, "time")
			listed[entry["caller"]] = entry
		}
	}
	for caller, targets := range map[string]float64{"binder": 1, "importer": 2} {
		want := map[string]any{"level": "INFO", "msg": "registry listed", "caller": caller, "targets": targets}
		if !maps.Equal(listed[caller], want) {
			t.Errorf("%s: logged %v", caller, listed[caller])
		}
	}
}

func TestATargetRegistersWhatItsScopesHold(t *testing.T) {
	h := startUnregistered(t)
	bound, unbound := h.dial(t, h.clientTLS(true)), h.dial(t, h.clientTLS(false))
	registrar, importer := platformv1.NewRegistryServiceClient(bound), platformv1.NewRegistryServiceClient(unbound)
	scope := func(name string, methods ...string) *platformv1.Scope {
		return &platformv1.Scope{Name: name, Methods: methods}
	}
	register := func(target string, scopes ...*platformv1.Scope) (*platformv1.RegisterResponse, error) {
		return registrar.Register(t.Context(), &platformv1.RegisterRequest{Target: target, Scopes: scopes})
	}
	mint := func(tenant string) error {
		request := asked()
		request.Tenant = tenant
		_, err := platformv1.NewTokenServiceClient(unbound).Mint(h.withSecret(t), request)
		return err
	}

	if err := mint("tenant-a"); status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "the target has not registered" {
		t.Errorf("before the target registered: %v", err)
	}
	if err := mint("tenant-b"); status.Code(err) != codes.PermissionDenied {
		t.Errorf("a tenant not granted, before the target registered: %v", err)
	}
	listed, err := importer.List(h.withSecret(t), &platformv1.ListRequest{})
	if err != nil || len(listed.GetTargets()) != 2 || len(listed.GetTargets()[0].GetGrants()[0].GetMethods()) != 0 {
		t.Errorf("before the target registered it lists %v, %v", listed, err)
	}

	for _, target := range []string{"records", "nowhere"} {
		request := &platformv1.RegisterRequest{Target: target, Scopes: []*platformv1.Scope{scope("reading", granted)}}
		if _, err := importer.Register(h.withSecret(t), request); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s registered by another caller: %v", target, err)
		}
	}
	if err := mint("tenant-a"); status.Code(err) != codes.Unavailable {
		t.Errorf("after refused registrations: %v", err)
	}

	answer, err := register("records", scope("reading", granted), scope("later", other))
	if err != nil || !proto.Equal(answer, &platformv1.RegisterResponse{IgnoredScopes: []string{"later"}}) {
		t.Fatalf("Register = %v, %v", answer, err)
	}
	if err := mint("tenant-a"); err != nil {
		t.Errorf("after the target registered: %v", err)
	}

	_, err = register("records", scope("reading", other), scope("reading", other))
	if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "SCOPE_NAMED_TWICE, scope reading" {
		t.Errorf("a scope named twice: %v", err)
	}
	if err := mint("tenant-a"); err != nil {
		t.Errorf("after a refused registration: %v", err)
	}

	declare := func(dimensions ...*platformv1.Dimension) error {
		request := &platformv1.RegisterRequest{Target: "records", Scopes: []*platformv1.Scope{scope("reading", granted)}, Dimensions: dimensions}
		_, err := registrar.Register(t.Context(), request)
		return err
	}
	named := &platformv1.Dimension{Name: "example.name", Methods: []string{granted}}
	if err := declare(named); err != nil {
		t.Fatal(err)
	}
	err = declare(named, named)
	if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "DIMENSION_NAMED_TWICE, dimension example.name" {
		t.Errorf("a dimension named twice: %v", err)
	}

	if _, err := register("records", scope("reading", other)); err != nil {
		t.Fatal(err)
	}
	if err := mint("tenant-a"); status.Code(err) != codes.PermissionDenied {
		t.Errorf("a method the scope no longer holds: %v", err)
	}
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}

	logs := h.logs.String()
	for _, want := range []string{
		`"reason":"TARGET_NOT_REGISTERED","target":"records","tenant":"tenant-a"`,
		`"msg":"registration refused","caller":"importer","reason":"NOT_REGISTRAR","target":"records"`,
		`"msg":"registration refused","caller":"binder","reason":"SCOPE_NAMED_TWICE, scope reading","target":"records"`,
		`"msg":"target registered","caller":"binder","target":"records"`,
		`"msg":"scopes ignored","caller":"binder","target":"records","scopes":["later"]`,
		`"msg":"scope changed","caller":"binder","target":"records","scope":"reading","added":["` + other + `"],"removed":["` + granted + `"]`,
		`"msg":"dimension changed","caller":"binder","target":"records","dimension":"example.name","added":["` + granted + `"],"removed":null`,
		`"msg":"dimension changed","caller":"binder","target":"records","dimension":"example.name","added":null,"removed":["` + granted + `"]`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("no %s in %s", want, logs)
		}
	}
}

type broken struct{ Registry }

func (broken) Register(string, string, []registry.Scope, []registry.Dimension) (registry.Registration, error) {
	return registry.Registration{}, errors.New("the registry is broken")
}

func TestAFailedRegistrationIsLogged(t *testing.T) {
	var logs buffer
	report, err := NewReporter(slog.New(slog.NewJSONHandler(&logs, nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, _, _, _ := parts(t, strings.Repeat("A", 64), syntax.SHA384([]byte(strings.Repeat("A", 43))))
	identity, err := authenticator.Authenticate(tls.ConnectionState{HandshakeComplete: true}, []string{"Secret " + strings.Repeat("A", 43)})
	if err != nil {
		t.Fatal(err)
	}
	service := &registryService{registry: broken{}, report: report}

	_, err = service.Register(context.WithValue(t.Context(), identityKey{}, identity), &platformv1.RegisterRequest{Target: "records"})

	if status.Code(err) != codes.Internal || status.Convert(err).Message() != "internal error" {
		t.Error(err)
	}
	if !strings.Contains(logs.String(), `"msg":"registration failed","caller":"importer","error":"the registry is broken"`) {
		t.Error(logs.String())
	}
}

func TestOnlyGetKeysIsServedWithoutACredential(t *testing.T) {
	h := start(t)
	connection := h.dial(t, h.clientTLS(false))
	var methods int

	for service, info := range h.serving.grpc.GetServiceInfo() {
		for _, method := range info.Methods {
			name := "/" + service + "/" + method.Name
			want := codes.Unauthenticated
			if name == platformv1.KeyService_GetKeys_FullMethodName {
				want = codes.OK
			}

			err := connection.Invoke(t.Context(), name, &emptypb.Empty{}, &emptypb.Empty{})

			if status.Code(err) != want {
				t.Errorf("%s: %v", name, err)
			}
			methods++
		}
	}
	if methods < 4 {
		t.Errorf("%d methods are served", methods)
	}
}

func TestRefusedHandshakeIsLogged(t *testing.T) {
	h := start(t)
	config := h.clientTLS(false)
	config.CurvePreferences = []tls.CurveID{tls.X25519}

	_, err := platformv1.NewKeyServiceClient(h.dial(t, config)).GetKeys(t.Context(), &platformv1.GetKeysRequest{})
	if status.Code(err) != codes.Unavailable {
		t.Fatal(err)
	}
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}

	if logs := h.logs.String(); !strings.Contains(logs, `"msg":"handshake failed"`) {
		t.Error(logs)
	}
}

func TestStoppingEndsAStalledRequest(t *testing.T) {
	h := start(t)
	connection := h.dial(t, h.clientTLS(false))
	stream, err := connection.NewStream(t.Context(), &grpc.StreamDesc{ClientStreams: true}, platformv1.KeyService_GetKeys_FullMethodName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := platformv1.NewKeyServiceClient(connection).GetKeys(t.Context(), &platformv1.GetKeysRequest{}); err != nil {
		t.Fatal(err)
	}

	if err := h.stop(); err != nil {
		t.Fatal(err)
	}

	if err := stream.RecvMsg(&platformv1.GetKeysResponse{}); err == nil || err == io.EOF {
		t.Errorf("the stalled request ended with %v", err)
	}
}

func TestStoppedBeforeServing(t *testing.T) {
	report, err := NewReporter(slog.New(slog.DiscardHandler), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, minter, targets, _ := parts(t, strings.Repeat("A", 64), strings.Repeat("B", 64))
	serving, err := New(Settings{TLS: &tls.Config{}, KeySet: []byte("{}"), KeyIDs: []string{"one"}, Drain: time.Second}, authenticator, minter, targets, report)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := serving.Serve(ctx, bufconn.Listen(1)); err != nil {
		t.Error(err)
	}
}

func TestNewRefuses(t *testing.T) {
	report, err := NewReporter(slog.New(slog.DiscardHandler), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, minter, targets, _ := parts(t, strings.Repeat("A", 64), strings.Repeat("B", 64))
	complete := Settings{TLS: &tls.Config{}, KeySet: []byte("{}"), KeyIDs: []string{"one"}, Drain: time.Second}

	for name, build := range map[string]func() (*Server, error){
		"no TLS": func() (*Server, error) {
			return New(Settings{KeySet: complete.KeySet, KeyIDs: complete.KeyIDs, Drain: complete.Drain}, authenticator, minter, targets, report)
		},
		"no key set": func() (*Server, error) {
			return New(Settings{TLS: complete.TLS, KeyIDs: complete.KeyIDs, Drain: complete.Drain}, authenticator, minter, targets, report)
		},
		"no key id": func() (*Server, error) {
			return New(Settings{TLS: complete.TLS, KeySet: complete.KeySet, Drain: complete.Drain}, authenticator, minter, targets, report)
		},
		"no drain time": func() (*Server, error) {
			return New(Settings{TLS: complete.TLS, KeySet: complete.KeySet, KeyIDs: complete.KeyIDs}, authenticator, minter, targets, report)
		},
		"no authenticator": func() (*Server, error) { return New(complete, nil, minter, targets, report) },
		"no minter":        func() (*Server, error) { return New(complete, authenticator, nil, targets, report) },
		"no registry":      func() (*Server, error) { return New(complete, authenticator, minter, nil, report) },
		"no reporter":      func() (*Server, error) { return New(complete, authenticator, minter, targets, nil) },
	} {
		if serving, err := build(); serving != nil || err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewReporter(nil, time.Now); err == nil {
		t.Error("a reporter without a logger")
	}
}
