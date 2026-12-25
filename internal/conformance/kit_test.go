package conformance

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/tokencases"
	"github.com/magntre/core/tlsprofile"
	"github.com/magntre/core/token"
)

const (
	targetHost = "target.example"
	method     = "/example.v1.Service/Method"
)

type judge func(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason)

func faithful(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason) {
	if _, err := verifier.Verify(ctx, request); err != nil {
		refusal, ok := errors.AsType[*token.Refusal](err)
		if !ok {
			return codes.Internal, ""
		}
		return statusOf(refusal.Reason), refusal.Reason
	}
	return codes.OK, ""
}

const (
	fakeWindow = time.Second
	testWindow = fakeWindow + 100*time.Millisecond
	testAgain  = 2 * time.Second
)

type keys struct {
	fetch  func(context.Context) (*token.KeySet, error)
	window time.Duration

	mutex   sync.Mutex
	set     *token.KeySet
	refetch time.Time
}

func (k *keys) Current() *token.KeySet {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	return k.set
}

func (k *keys) Refresh(ctx context.Context) *token.KeySet {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	if k.window >= 0 && time.Since(k.refetch) >= k.window {
		k.refetch = time.Now()
		if set, err := k.fetch(ctx); err == nil {
			k.set = set
		}
	}
	return k.set
}

func (k *keys) start(ctx context.Context) {
	for ctx.Err() == nil {
		set, err := k.fetch(ctx)
		if err == nil {
			k.mutex.Lock()
			defer k.mutex.Unlock()
			k.set = set
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func register(ctx context.Context, client platformv1.RegistryServiceClient) {
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Secret "+strings.Repeat("A", 43))
	for ctx.Err() == nil {
		_, _ = client.Register(ctx, &platformv1.RegisterRequest{Target: "a-target"}, grpc.WaitForReady(true))
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
}

type fake struct {
	authority *authority
	listener  *bufconn.Listener
	lax       bool
	window    time.Duration
}

func newFake(t *testing.T) fake {
	t.Helper()
	own, err := newAuthority("target CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return fake{authority: own, listener: bufconn.Listen(64 << 10), window: fakeWindow}
}

func (f fake) start(t *testing.T, dir string, core *bufconn.Listener, judged judge) {
	t.Helper()
	pool := func(name string) *x509.CertPool {
		text, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		read := x509.NewCertPool()
		if !read.AppendCertsFromPEM(text) {
			t.Fatal("no certificate in " + name)
		}
		return read
	}
	certificate, err := f.authority.server(targetHost, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	config, err := tlsprofile.Server(certificate, pool("caller-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if f.lax {
		config = &tls.Config{Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequestClientCert,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}}
	}

	connection, err := grpc.NewClient("passthrough:///core",
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			RootCAs:          pool("core-ca.pem"),
			ServerName:       coreHost,
		})),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return core.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	client := platformv1.NewKeyServiceClient(connection)
	source := &keys{window: f.window, fetch: func(ctx context.Context) (*token.KeySet, error) {
		response, err := client.GetKeys(ctx, &platformv1.GetKeysRequest{}, grpc.WaitForReady(true))
		if err != nil {
			return nil, err
		}
		return token.ParseKeySet([]byte(response.GetJwks()), time.Now())
	}}
	verifier, err := token.NewVerifier(Issuer, "a-target", nil, source, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	go source.start(t.Context())
	go register(t.Context(), platformv1.NewRegistryServiceClient(connection))

	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(config)))
	server.RegisterService(&grpc.ServiceDesc{
		ServiceName: "example.v1.Service",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "Method", Handler: func(_ any, ctx context.Context, decode func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
			if err := decode(&emptypb.Empty{}); err != nil {
				return nil, err
			}
			var connection tls.ConnectionState
			if caller, ok := peer.FromContext(ctx); ok {
				if secured, ok := caller.AuthInfo.(credentials.TLSInfo); ok {
					connection = secured.State
				}
			}
			code, reason := judged(ctx, verifier, token.Request{
				Connection:    connection,
				Authorization: metadata.ValueFromIncomingContext(ctx, "authorization"),
				Method:        method,
			})
			if reason != "" {
				_ = grpc.SetTrailer(ctx, metadata.Pairs(reasonHeader, string(reason)))
			}
			if code != codes.OK {
				return nil, status.Error(code, "a message the kit must not print")
			}
			return &emptypb.Empty{}, nil
		}}},
	}, struct{}{})
	go func() { _ = server.Serve(f.listener) }()
	t.Cleanup(server.Stop)
}

func checkFake(t *testing.T, judged judge) (kept bool, output string, err error) {
	t.Helper()
	target := newFake(t)
	dir := t.TempDir()
	kit, err := New(Config{
		Dir:         dir,
		CoreHost:    coreHost,
		Target:      targetHost + ":443",
		TargetCA:    target.authority.pool(),
		Audience:    "a-target",
		Tenant:      DefaultTenant,
		Method:      method,
		Wait:        10 * time.Second,
		Verbose:     true,
		DialsTarget: func(ctx context.Context) (net.Conn, error) { return target.listener.DialContext(ctx) },
	})
	if err != nil {
		t.Fatal(err)
	}
	kit.window, kit.again, kit.poll = testWindow, testAgain, 20*time.Millisecond
	core := bufconn.Listen(64 << 10)
	target.start(t, dir, core, judged)
	var out bytes.Buffer
	kept, err = kit.Run(t.Context(), core, &out)
	return kept, out.String(), err
}

func TestATargetThatKeepsTheRulesPasses(t *testing.T) {
	t.Parallel()
	var dropped atomic.Bool
	kept, output, err := checkFake(t, func(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason) {
		code, reason := faithful(ctx, verifier, request)
		if reason == token.ReasonBadSignature && dropped.CompareAndSwap(false, true) {
			return codes.Unavailable, ""
		}
		return code, reason
	})
	if err != nil || !kept {
		t.Fatalf("kept %v, %v\n%s", kept, err, output)
	}
	for _, want := range []string{"ok    a good token is accepted", "ok    a call without a token is refused",
		"ok    token: another certificate", "ok    token: method not listed", "ok    token: 8192 bytes",
		"ok    token: just expired", "ok    a refused connection cannot be resumed", "ok    a call before the first key set is refused", "ok    a token of a newly published key is accepted", "ok    unknown keys do not each cause a fetch", "ok    the target registers again", "checked 218, failed 0",
		"token cases that cannot be sent from outside: 47\n"} {
		if !strings.Contains(output, want) {
			t.Errorf("no %q in\n%s", want, output)
		}
	}
}

func TestAFaultyTargetFails(t *testing.T) {
	answering := func(code codes.Code, reason token.Reason) judge {
		return func(context.Context, *token.Verifier, token.Request) (codes.Code, token.Reason) { return code, reason }
	}
	wrongStatus := func(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason) {
		code, reason := faithful(ctx, verifier, request)
		if code != codes.OK {
			code = codes.PermissionDenied
		}
		return code, reason
	}
	refusingWith := func(code codes.Code) judge {
		return func(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason) {
			if len(request.Authorization) == 0 {
				return faithful(ctx, verifier, request)
			}
			return code, ""
		}
	}
	for name, test := range map[string]struct {
		judged judge
		want   string
	}{
		"denies a good token":      {refusingWith(codes.PermissionDenied), "want accepted, got PermissionDenied without a reason"},
		"breaks on a good token":   {refusingWith(codes.Unknown), "want accepted, got Unknown without a reason"},
		"accepts everything":       {answering(codes.OK, ""), "want Unauthenticated MISSING_TOKEN, got OK without a reason"},
		"refuses everything":       {answering(codes.Unauthenticated, token.ReasonMalformed), "want accepted, got Unauthenticated MALFORMED"},
		"gives no reason":          {answering(codes.Unauthenticated, ""), "got Unauthenticated without a reason"},
		"wrong status":             {wrongStatus, "got PermissionDenied MISSING_TOKEN"},
		"a reason that is a value": {answering(codes.Unauthenticated, "Bearer abc"), "a reason that is not one"},
	} {
		t.Run(name, func(t *testing.T) {
			kept, output, err := checkFake(t, test.judged)
			if kept || err != nil {
				t.Fatalf("kept %v, %v", kept, err)
			}
			for _, want := range []string{test.want, "checked 3, failed"} {
				if !strings.Contains(output, want) {
					t.Errorf("no %q in\n%s", want, output)
				}
			}
			for _, secret := range []string{"Bearer", "eyJ", "must not print"} {
				if strings.Contains(output, secret) {
					t.Errorf("%q was printed:\n%s", secret, output)
				}
			}
		})
	}
}

func TestTheKitWaitsForATargetThatHasNoKeysYet(t *testing.T) {
	t.Parallel()
	asked := 0
	late := func(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason) {
		if asked++; asked == 1 {
			return codes.Unavailable, token.ReasonKeySetUnavailable
		}
		return faithful(ctx, verifier, request)
	}
	if kept, output, err := checkFake(t, late); err != nil || !kept {
		t.Fatalf("kept %v, %v\n%s", kept, err, output)
	}
}

func TestATargetMayRefuseATenantByItsOwnRules(t *testing.T) {
	t.Parallel()
	kept, output, err := checkFake(t, func(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason) {
		caller, err := verifier.Verify(ctx, request)
		if err == nil && caller.Tenant != DefaultTenant {
			return codes.PermissionDenied, ""
		}
		return faithful(ctx, verifier, request)
	})
	if err != nil || !kept || !strings.Contains(output, "not judged: token: longest tenant:") {
		t.Fatalf("kept %v, %v\n%s", kept, err, output)
	}
}

func TestATargetThatBreaksARuleFailsThatCase(t *testing.T) {
	t.Parallel()
	kept, output, err := checkFake(t, func(ctx context.Context, verifier *token.Verifier, request token.Request) (codes.Code, token.Reason) {
		switch code, reason := faithful(ctx, verifier, request); reason {
		case token.ReasonBindingMismatch:
			return codes.OK, ""
		case token.ReasonUnknownKey:
			return codes.Unavailable, ""
		default:
			return code, reason
		}
	})
	for _, want := range []string{
		"FAIL  token: no certificate: want Unauthenticated BINDING_MISMATCH",
		"FAIL  token: unknown kid: want Unauthenticated UNKNOWN_KEY, got Unavailable",
		"not checked by",
	} {
		if kept || err != nil || !strings.Contains(output, want) {
			t.Errorf("kept %v, %v\n%s", kept, err, output)
		}
	}
}

func TestATargetWithLaxTLSFailsTheConnectionChecks(t *testing.T) {
	t.Parallel()
	target := newFake(t)
	target.lax = true
	dir := t.TempDir()
	kit, err := New(Config{
		Dir:         dir,
		CoreHost:    coreHost,
		Target:      targetHost + ":443",
		TargetCA:    target.authority.pool(),
		Audience:    "a-target",
		Tenant:      DefaultTenant,
		Method:      method,
		Wait:        time.Second,
		DialsTarget: func(ctx context.Context) (net.Conn, error) { return target.listener.DialContext(ctx) },
	})
	if err != nil {
		t.Fatal(err)
	}
	core := bufconn.Listen(64 << 10)
	served := make(chan error, 1)
	go func() { served <- kit.core.serve(t.Context(), core) }()
	t.Cleanup(func() {
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	target.start(t, dir, core, faithful)
	var out bytes.Buffer
	if err := kit.certificates(t.Context(), &report{out: &out, verbose: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"FAIL  a certificate from another CA is refused: want no answer, got OK",
		"FAIL  a certificate that has expired is refused: want no answer, got OK",
		"FAIL  a certificate that is not yet valid is refused: want no answer, got OK",
		"FAIL  a certificate that is a CA certificate is refused: want no answer, got OK",
		"FAIL  a certificate for server authentication is refused: want no answer, got OK",
		"FAIL  a certificate for client and server authentication is refused: want no answer, got OK",
		"FAIL  a certificate without an extended key usage is refused: want no answer, got OK",
		"FAIL  a certificate with a key that is not ML-DSA-87 is refused: want no answer, got OK",
		"FAIL  a connection with another key exchange group is refused: the target completed the handshake",
		"FAIL  a second connection does not resume the first: the second connection resumed the first",
		"FAIL  a refused connection cannot be resumed",
		"ok    a good token is still accepted",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
}

func TestATargetThatStaysSilentBreaksTheConnectionChecks(t *testing.T) {
	t.Parallel()
	kit, err := New(Config{
		Dir:      t.TempDir(),
		CoreHost: coreHost,
		Target:   targetHost + ":443",
		TargetCA: x509.NewCertPool(),
		Audience: "a-target",
		Tenant:   DefaultTenant,
		Method:   method,
		Wait:     time.Second,
		DialsTarget: func(context.Context) (net.Conn, error) {
			near, _ := net.Pipe()
			return near, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	kit.target.patience = 50 * time.Millisecond
	var out bytes.Buffer
	if err := kit.certificates(t.Context(), &report{out: &out}); !errors.Is(err, errSilent) {
		t.Errorf("want the last check to be one that cannot be made, got %v", err)
	}
	for _, want := range []string{
		"FAIL  a certificate from another CA is refused: the target did not close the connection",
		"FAIL  a connection with another key exchange group is refused: the target neither answered",
		"FAIL  a second connection does not resume the first: the target neither answered",
		"FAIL  a refused connection cannot be resumed: the target neither answered",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
}

func playedKit(t *testing.T, target fake) (*Kit, string) {
	t.Helper()
	dir := t.TempDir()
	kit, err := New(Config{
		Dir:         dir,
		CoreHost:    coreHost,
		Target:      targetHost + ":443",
		TargetCA:    target.authority.pool(),
		Audience:    "a-target",
		Tenant:      DefaultTenant,
		Method:      method,
		Wait:        time.Second,
		DialsTarget: func(ctx context.Context) (net.Conn, error) { return target.listener.DialContext(ctx) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return kit, dir
}

func TestATargetThatFetchesKeysWronglyFails(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		window time.Duration
		want   string
	}{
		"for every unknown key": {0, "FAIL  unknown keys do not each cause a fetch: 5 tokens caused 5 fetches"},
		"never again":           {-1, "FAIL  a token of a newly published key is accepted"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			keysAgainst(t, test.window, test.want)
		})
	}
}

func keysAgainst(t *testing.T, window time.Duration, want string) {
	t.Helper()
	target := newFake(t)
	target.window = window
	kit, dir := playedKit(t, target)
	core := bufconn.Listen(64 << 10)
	served := make(chan error, 1)
	go func() { served <- kit.core.serve(t.Context(), core) }()
	t.Cleanup(func() {
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	target.start(t, dir, core, faithful)
	<-kit.core.fetched()
	var out bytes.Buffer
	if err := kit.keys(t.Context(), &report{out: &out}, &out, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), want) {
		t.Errorf("no %q in\n%s", want, out.String())
	}
}

func TestALateFirstRegistrationStillGetsItsTimeToRepeat(t *testing.T) {
	t.Parallel()
	kit, _ := playedKit(t, newFake(t))
	kit.again, kit.poll = 2*time.Second, 10*time.Millisecond
	since := time.Now().Add(200*time.Millisecond - kit.again)
	for _, after := range []time.Duration{50 * time.Millisecond, 400 * time.Millisecond} {
		time.AfterFunc(after, func() { kit.core.record(registration{target: "a-target", secret: true}) })
	}
	var out bytes.Buffer
	if err := kit.registration(t.Context(), &report{out: &out, verbose: true}, &out, since); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ok    the target registers again") {
		t.Errorf("a target that registers again was failed:\n%s", out.String())
	}
}

func TestWhatATargetRegistersIsChecked(t *testing.T) {
	t.Parallel()
	good := registration{target: "a-target", secret: true}
	for name, test := range map[string]struct {
		made []registration
		want string
	}{
		"nothing":         {want: "FAIL  the target registers: no registration arrived"},
		"once":            {[]registration{good}, "FAIL  the target registers again"},
		"another name":    {[]registration{good, {target: "other", secret: true}}, "FAIL  a registration names the target"},
		"no credential":   {[]registration{good, {target: "a-target"}}, "FAIL  a registration carries one credential"},
		"two credentials": {[]registration{good, {target: "a-target", secret: true, certificate: true}}, "FAIL  a registration carries one credential"},
		"a bad secret":    {[]registration{good, {target: "a-target", malformed: true, certificate: true}}, "FAIL  a registration carries one credential"},
		"as it should":    {[]registration{good, {target: "a-target", certificate: true}}, "ok    the target registers again"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kit, _ := playedKit(t, newFake(t))
			kit.again, kit.poll = 50*time.Millisecond, 10*time.Millisecond
			for _, made := range test.made {
				kit.core.record(made)
			}
			var out bytes.Buffer
			if err := kit.registration(t.Context(), &report{out: &out, verbose: true}, &out, time.Now()); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), test.want) {
				t.Errorf("no %q in\n%s", test.want, out.String())
			}
		})
	}
}

func TestTheCasesLeftOutAreInTheTable(t *testing.T) {
	table := tokencases.Table(tokencases.Setup{Audience: "a-target", Issuer: Issuer, Method: method, Certificate: []byte{1}})
	for _, name := range append(nearTheAllowance(), baselineCases()...) {
		if _, found := table[name]; !found {
			t.Errorf("no case %q", name)
		}
	}
}

func TestACallWithoutAnAnswerIsNotABrokenRule(t *testing.T) {
	gone := func(context.Context, *token.Verifier, token.Request) (codes.Code, token.Reason) {
		return codes.Unavailable, ""
	}
	kept, output, err := checkFake(t, gone)
	if kept || err == nil || !strings.Contains(err.Error(), "the check could not be made") {
		t.Fatalf("kept %v, %v\n%s", kept, err, output)
	}
	if strings.Contains(output, "FAIL") || strings.Contains(err.Error(), "must not print") {
		t.Errorf("%v\n%s", err, output)
	}
}

func TestATargetWithoutTheMethodCannotBeChecked(t *testing.T) {
	absent := func(context.Context, *token.Verifier, token.Request) (codes.Code, token.Reason) {
		return codes.Unimplemented, ""
	}
	kept, output, err := checkFake(t, absent)
	if kept || err == nil || !strings.Contains(err.Error(), "no unary method "+method) {
		t.Fatalf("kept %v, %v\n%s", kept, err, output)
	}
}

func TestATargetThatDemandsACertificateCannotBeChecked(t *testing.T) {
	own, err := newAuthority("target CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := own.server(targetHost, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	config, err := tlsprofile.Server(certificate, own.pool())
	if err != nil {
		t.Fatal(err)
	}
	config.ClientAuth = tls.RequireAnyClientCert
	listener := bufconn.Listen(64 << 10)
	go func() {
		for {
			accepted, err := listener.Accept()
			if err != nil {
				return
			}
			_ = tls.Server(accepted, config).Handshake()
			_ = accepted.Close()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	called, err := newTarget(targetHost+":443", method, own.pool(),
		func(ctx context.Context) (net.Conn, error) { return listener.DialContext(ctx) })
	if err != nil {
		t.Fatal(err)
	}
	if err := called.connect(t.Context()); err == nil || !strings.Contains(err.Error(), "certificate required") {
		t.Fatalf("connected: %v", err)
	}
}

func TestATargetThatNeverFetchesTheKeysEndsTheRun(t *testing.T) {
	kit, err := New(Config{Dir: t.TempDir(), CoreHost: coreHost, Target: targetHost + ":443", TargetCA: x509.NewCertPool(),
		Audience: "a-target", Tenant: DefaultTenant, Method: method, Wait: time.Millisecond,
		DialsTarget: func(context.Context) (net.Conn, error) { return nil, errors.New("not to be called") }})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	kept, err := kit.Run(t.Context(), bufconn.Listen(64<<10), &out)
	if kept || err == nil || !strings.Contains(err.Error(), "did not fetch the keys") {
		t.Fatalf("kept %v, %v", kept, err)
	}
}

func TestAKitNeedsUsableSettings(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"no method path": func(c *Config) { c.Method = "Method" },
		"no port":        func(c *Config) { c.Target = targetHost },
		"no audience":    func(c *Config) { c.Audience = "" },
		"no waiting":     func(c *Config) { c.Wait = 0 },
	} {
		config := Config{Dir: t.TempDir(), CoreHost: coreHost, Target: targetHost + ":443", TargetCA: x509.NewCertPool(),
			Audience: "a-target", Tenant: DefaultTenant, Method: method, Wait: time.Second,
			DialsTarget: func(context.Context) (net.Conn, error) { return nil, nil }}
		change(&config)
		if _, err := New(config); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
