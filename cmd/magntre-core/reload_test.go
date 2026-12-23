package main

import (
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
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
	"github.com/magntre/core/internal/certtest"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/server"
	"github.com/magntre/core/internal/syntax"
)

const reading = "/example.records.v1.RecordService/Get"

func digestOf(name string) string {
	return syntax.SHA384([]byte(name))
}

func secretCaller(name string) map[string]any {
	return map[string]any{"name": name, "secrets": []any{digestOf(name)}}
}

func document() map[string]any {
	reader := secretCaller("reader")
	reader["grants"] = []any{map[string]any{"target": "records", "tenants": []any{"tenant-a"}, "scopes": []any{"reading"}}}
	return map[string]any{
		"issuer": "core.example",
		"targets": []any{map[string]any{
			"name": "records", "address": "records.internal:8443", "registeredBy": "registrar", "scopes": []any{"reading"},
		}},
		"callers": []any{secretCaller("registrar"), reader},
		"server": map[string]any{
			"listen": "127.0.0.1:8443", "certificate": "/server.pem", "key": "/server.key",
			"callerCAs": "/callers.pem", "signingKey": "/signing.key",
		},
	}
}

func save(t *testing.T, path string, content map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

type reloadable struct {
	*reloader
	registry *registry.Registry
	log      *strings.Builder
}

func readyToReload(t *testing.T) reloadable {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	save(t, path, document())
	loaded, _, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	targets := registry.New(loaded.Declarations())
	if _, err := targets.Register("registrar", "records", []registry.Scope{{Name: "reading", Methods: []string{reading}}}, nil); err != nil {
		t.Fatal(err)
	}
	log := &strings.Builder{}
	report, err := server.NewReporter(slog.New(slog.NewJSONHandler(log, nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	callers := &directory{}
	callers.current.Store(loaded)
	configured, _ := loaded.Server()
	return reloadable{
		reloader: &reloader{path: path, issuer: loaded.Issuer(), server: configured, callers: callers, targets: targets, report: report},
		registry: targets,
		log:      log,
	}
}

func (r reloadable) knows(name string) bool {
	_, found := r.callers.CallerOfSecret(digestOf(name))
	return found
}

func (r reloadable) holds() []string {
	return r.registry.Methods("records", []string{"reading"})
}

func digestOfFile(data []byte) string {
	sum := sha512.Sum384(data)
	return hex.EncodeToString(sum[:])
}

func TestAReloadAppliesTheFileAndKeepsWhatStillStands(t *testing.T) {
	ready := readyToReload(t)
	changed := document()
	changed["callers"] = append(changed["callers"].([]any), secretCaller("newcomer"))
	changed["server"].(map[string]any)["publishedKeys"] = []any{}
	data := save(t, ready.path, changed)

	ready.reload()

	if !ready.knows("newcomer") || !slices.Equal(ready.holds(), []string{reading}) {
		t.Errorf("known %v, holds %q", ready.knows("newcomer"), ready.holds())
	}
	for _, want := range []string{`"msg":"configuration reloaded"`, `"sha384":"` + digestOfFile(data) + `"`, `"targets":1`, `"callers":3`, "take a restart"} {
		if !strings.Contains(ready.log.String(), want) {
			t.Errorf("no %s in %s", want, ready.log)
		}
	}
	if strings.Contains(ready.log.String(), "droppedRegistrations") {
		t.Error(ready.log)
	}
}

func TestAReloadSaysWhichRegistrationsItDropped(t *testing.T) {
	ready := readyToReload(t)
	changed := document()
	changed["targets"].([]any)[0].(map[string]any)["scopes"] = []any{"reading", "writing"}
	save(t, ready.path, changed)

	ready.reload()

	if ready.holds() != nil || !strings.Contains(ready.log.String(), `"droppedRegistrations":["records"]`) {
		t.Errorf("holds %q, %s", ready.holds(), ready.log)
	}
}

func TestARefusedReloadChangesNothing(t *testing.T) {
	member := func(content map[string]any) map[string]any { return content["server"].(map[string]any) }
	for name, test := range map[string]struct {
		change func(map[string]any)
		spoil  func(path string) error
		want   string
		unread bool
	}{
		"a file that does not parse": {change: func(c map[string]any) { c["unexpected"] = 1 }, want: "unknown member"},
		"another issuer":             {change: func(c map[string]any) { c["issuer"] = "other.example" }, want: "issuer: a change of this member takes a restart"},
		"another listen address":     {change: func(c map[string]any) { member(c)["listen"] = "127.0.0.1:9443" }, want: "server: a change of this member takes a restart"},
		"another published key":      {change: func(c map[string]any) { member(c)["publishedKeys"] = []any{"/old.pub"} }, want: "server: a change"},
		"no server member":           {change: func(c map[string]any) { delete(c, "server") }, want: "server: a change"},
		"a file others can write":    {spoil: func(path string) error { return os.Chmod(path, 0o666) }, want: "can be written by", unread: true},
		"no file":                    {spoil: os.Remove, want: "no such file", unread: true},
	} {
		t.Run(name, func(t *testing.T) {
			ready := readyToReload(t)
			changed := document()
			changed["targets"].([]any)[0].(map[string]any)["scopes"] = []any{"reading", "writing"}
			changed["callers"] = append(changed["callers"].([]any), secretCaller("newcomer"))
			if test.change != nil {
				test.change(changed)
			}
			data := save(t, ready.path, changed)
			if test.spoil != nil {
				if err := test.spoil(ready.path); err != nil {
					t.Fatal(err)
				}
			}

			ready.reload()

			if ready.knows("newcomer") || !ready.knows("reader") || !slices.Equal(ready.holds(), []string{reading}) {
				t.Errorf("newcomer %v, reader %v, holds %q", ready.knows("newcomer"), ready.knows("reader"), ready.holds())
			}
			log := ready.log.String()
			if !strings.Contains(log, `"level":"ERROR","msg":"configuration refused"`) || !strings.Contains(log, test.want) {
				t.Error(log)
			}
			if strings.Contains(log, digestOfFile(data)) == test.unread {
				t.Error(log)
			}
			if strings.Contains(log, digestOf("reader")) || strings.Contains(log, digestOf("newcomer")) {
				t.Error("the log holds the digest of a credential")
			}
		})
	}
}

func TestServeAsksForSignalsBeforeItReadsTheFile(t *testing.T) {
	path, _ := serverConfiguration(t)
	later := path + ".later"
	if err := os.Rename(path, later); err != nil {
		t.Fatal(err)
	}
	listening := quiet()
	listening.listen = func(string, string) (net.Listener, error) { return bufconn.Listen(1), nil }
	var asked []os.Signal
	listening.notify = func(_ chan<- os.Signal, signals ...os.Signal) {
		asked = signals
		if err := os.Rename(later, path); err != nil {
			t.Error(err)
		}
	}

	code, _, stderr := started(t, listening, "serve", path)

	if code != 0 || !slices.Equal(asked, []os.Signal{syscall.SIGHUP}) || !strings.Contains(stderr, `"msg":"configuration read"`) {
		t.Errorf("%d, %v, %q", code, asked, stderr)
	}
}

type lines chan string

func (l lines) Write(data []byte) (int, error) {
	l <- string(data)
	return len(data), nil
}

func (l lines) await(t *testing.T, want string) {
	t.Helper()
	var seen []string
	timeout := time.After(5 * time.Second)
	for {
		select {
		case line := <-l:
			if strings.Contains(line, want) {
				return
			}
			seen = append(seen, line)
		case <-timeout:
			t.Fatalf("no %q in %q", want, seen)
		}
	}
}

func TestAWithdrawnCredentialIsRefusedOnTheOpenConnection(t *testing.T) {
	path, files := serverConfiguration(t)
	caller := certtest.Leaf(t, certtest.Key(t, mldsa.MLDSA87()), files.callers, x509.ExtKeyUsageClientAuth)
	secret := syntax.EncodeBase64(make([]byte, 32))
	digest, err := policy.SecretDigest(secret)
	if err != nil {
		t.Fatal(err)
	}
	listCallers := func(callers ...any) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var content map[string]any
		if err := json.Unmarshal(data, &content); err != nil {
			t.Fatal(err)
		}
		content["callers"] = append([]any{}, callers...)
		save(t, path, content)
	}
	listCallers(
		map[string]any{"name": "certified", "certificates": []any{certs.Thumbprint(caller.Certificate)}},
		map[string]any{"name": "secretive", "secrets": []any{digest}},
	)

	listener := bufconn.Listen(64 << 10)
	signals := make(chan chan<- os.Signal, 1)
	running := quiet()
	running.listen = func(string, string) (net.Listener, error) { return listener, nil }
	running.notify = func(to chan<- os.Signal, _ ...os.Signal) { signals <- to }
	log := make(lines, 100)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"serve", path}, strings.NewReader(""), io.Discard, log, running) }()
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != 0 {
			t.Error(code)
		}
	})
	log.await(t, `"msg":"configuration read"`)

	var dials atomic.Int32
	connect := func(presented ...tls.Certificate) platformv1.RegistryServiceClient {
		config := &tls.Config{RootCAs: files.root.Pool(), ServerName: certtest.Host, CurvePreferences: []tls.CurveID{tls.MLKEM1024}, Certificates: presented}
		connection, err := grpc.NewClient("passthrough:///core",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				dials.Add(1)
				return listener.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(credentials.NewTLS(config)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		return platformv1.NewRegistryServiceClient(connection)
	}
	byCertificate, bySecret := connect(caller.TLS()), connect()
	list := func() (codes.Code, codes.Code) {
		_, certificate := byCertificate.List(t.Context(), &platformv1.ListRequest{})
		_, held := bySecret.List(metadata.AppendToOutgoingContext(t.Context(), "authorization", "Secret "+secret), &platformv1.ListRequest{})
		return status.Code(certificate), status.Code(held)
	}

	if certificate, held := list(); certificate != codes.OK || held != codes.OK {
		t.Fatalf("before the reload: %v, %v", certificate, held)
	}

	listCallers()
	(<-signals) <- syscall.SIGHUP
	log.await(t, `"msg":"configuration reloaded"`)

	if certificate, held := list(); certificate != codes.Unauthenticated || held != codes.Unauthenticated {
		t.Errorf("after the reload: %v, %v", certificate, held)
	}
	if dials.Load() != 2 {
		t.Errorf("%d connections for two callers", dials.Load())
	}
}
