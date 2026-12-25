package conformance

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/internal/tokencases"
	"github.com/magntre/core/token"
)

const (
	Issuer        = "conformance"
	DefaultTenant = "6f1c2b9e-3d4a-4f7e-9a51-0c8d2e6b7a13"

	settle = 35 * time.Second
	pause  = 200 * time.Millisecond
)

type Config struct {
	Dir         string
	CoreHost    string
	Target      string
	TargetCA    *x509.CertPool
	Audience    string
	Tenant      string
	Method      string
	Wait        time.Duration
	Verbose     bool
	DialsTarget Dialer
}

type Kit struct {
	config  Config
	core    *core
	target  *target
	setup   tokencases.Setup
	shown   map[certificateShown]*tls.Certificate
	callers *authority
	window  time.Duration
	again   time.Duration
	poll    time.Duration
}

func New(config Config) (*Kit, error) {
	if !syntax.IsIdentity(config.Audience) || !syntax.IsIdentity(config.Tenant) {
		return nil, errors.New("conformance: the audience and the tenant must be names a token can hold")
	}
	if !syntax.IsMethodPath(config.Method) {
		return nil, fmt.Errorf("conformance: %q is not a full gRPC method path", config.Method)
	}
	if config.TargetCA == nil || config.DialsTarget == nil || config.Wait <= 0 || config.Dir == "" || config.CoreHost == "" {
		return nil, errors.New("conformance: a folder, the core's host, the target's CA, a dialer and a waiting time are needed")
	}
	called, err := newTarget(config.Target, config.Method, config.TargetCA, config.DialsTarget)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	trust, err := newAuthorities(now)
	if err != nil {
		return nil, err
	}
	played, err := newCore(config.CoreHost, trust, now)
	if err != nil {
		return nil, err
	}
	if err := trust.write(config.Dir); err != nil {
		return nil, err
	}
	shown := map[certificateShown]*tls.Certificate{}
	for _, which := range []certificateShown{callerCertificate, otherCertificate} {
		certificate, err := trust.callers.caller(now)
		if err != nil {
			return nil, err
		}
		shown[which] = &certificate
	}
	setup := tokencases.Setup{
		Issuer:      Issuer,
		Audience:    config.Audience,
		Tenant:      config.Tenant,
		Method:      config.Method,
		OtherMethod: config.Method + "Unlisted",
		Key:         played.key,
		KeyID:       token.KeyID(played.key.PublicKey()),
		Authority:   trust.callers.certificate.Raw,

		Certificate:      shown[callerCertificate].Certificate[0],
		OtherCertificate: shown[otherCertificate].Certificate[0],
	}
	return &Kit{config: config, core: played, target: called, setup: setup, shown: shown, callers: trust.callers,
		window: refetchWindow, again: registerAgain, poll: pause}, nil
}

func (k *Kit) Run(ctx context.Context, listener net.Listener, out io.Writer) (kept bool, err error) {
	k.core.withhold(true)
	ctx, cancel := context.WithCancel(ctx)
	served := make(chan error, 1)
	go func() { served <- k.core.serve(ctx, listener) }()
	defer func() {
		cancel()
		err = errors.Join(err, <-served)
	}()

	fmt.Fprintf(out, "the CA certificates are in %s; start the target now, with issuer %q and audience %q\n",
		k.config.Dir, Issuer, k.config.Audience)
	waiting := time.NewTimer(k.config.Wait)
	defer waiting.Stop()
	select {
	case <-k.core.fetched():
	case <-ctx.Done():
		return false, ctx.Err()
	case <-waiting.C:
		return false, fmt.Errorf("conformance: the target did not fetch the keys within %v", k.config.Wait)
	}

	reached := time.Now()
	results := &report{out: out, verbose: k.config.Verbose}
	if err := k.withoutKeys(ctx, results); err != nil {
		return false, err
	}
	k.core.withhold(false)
	if err := k.baseline(ctx, results); err != nil {
		return false, err
	}
	if results.failed == 0 {
		if err := k.cases(ctx, results); err != nil {
			return false, err
		}
		sent := time.Now()
		if err := k.certificates(ctx, results); err != nil {
			return false, err
		}
		if err := k.keys(ctx, results, out, sent); err != nil {
			return false, err
		}
		if err := k.registration(ctx, results, out, reached); err != nil {
			return false, err
		}
	}
	results.end()
	return results.failed == 0, nil
}

func (k *Kit) baseline(ctx context.Context, results *report) error {
	if err := k.until(ctx, func() (bool, error) {
		err := k.target.connect(ctx)
		return err == nil, err
	}); err != nil {
		return fmt.Errorf("conformance: cannot connect to the target%s: %w", hint(err), err)
	}
	var got answer
	if err := k.until(ctx, func() (bool, error) {
		var err error
		got, err = k.ask(ctx, "accepted")
		return got.reason != string(token.ReasonKeySetUnavailable), err
	}); err != nil {
		return err
	}
	k.judge(results, "a good token is accepted", got, "")
	missing, err := k.ask(ctx, "no authorization")
	if err != nil {
		return err
	}
	k.judge(results, "a call without a token is refused", missing, token.ReasonMissingToken)
	return nil
}

func hint(err error) string {
	if strings.Contains(err.Error(), "handshake failure") {
		return " (a target built on some TLS libraries cannot be reached by this Go release, ADR 0004)"
	}
	return ""
}

func (k *Kit) until(ctx context.Context, done func() (bool, error)) error {
	deadline := time.Now().Add(settle)
	for {
		finished, err := done()
		if finished || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
	}
}

func (k *Kit) ask(ctx context.Context, name string) (answer, error) {
	setup := k.setup
	setup.Now = time.Now().Unix()
	attempt := setup.Attempt(tokencases.Table(setup)[name])
	return k.target.call(ctx, attempt.Request().Authorization, nil)
}

func (k *Kit) send(ctx context.Context, made sent) (answer, error) {
	return k.target.call(ctx, made.authorization, k.shown[made.certificate])
}

func (k *Kit) judge(results *report, name string, got answer, want token.Reason) {
	switch {
	case want == "" && got.accepted():
		results.kept(name)
	case want == "":
		results.broken(name, "want accepted, got "+got.String())
	case got.reason == string(want) && got.code == statusOf(want):
		results.kept(name)
	default:
		results.broken(name, fmt.Sprintf("want %v %s, got %v", statusOf(want), want, got))
	}
}
