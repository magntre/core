package conformance

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
)

const twoDays = 48 * time.Hour

type unfit struct {
	name        string
	certificate tls.Certificate
}

func unfitCertificates(callers *authority, now time.Time) ([]unfit, error) {
	strangers, err := newAuthority(callers.certificate.Subject.CommonName, now)
	if err != nil {
		return nil, err
	}
	client := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	server := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	var made []unfit
	for _, wanted := range []struct {
		name   string
		issuer *authority
		at     time.Time
		usage  []x509.ExtKeyUsage
		ca     bool
		key    mldsa.Parameters
	}{
		{name: "from another CA", issuer: strangers, usage: client},
		{name: "that has expired", at: now.Add(-twoDays), usage: client},
		{name: "that is not yet valid", at: now.Add(twoDays), usage: client},
		{name: "that is a CA certificate", ca: true, usage: client},
		{name: "for server authentication", usage: server},
		{name: "for client and server authentication", usage: append(client, server...)},
		{name: "without an extended key usage"},
		{name: "with a key that is not ML-DSA-87", usage: client, key: mldsa.MLDSA65()},
	} {
		if wanted.issuer == nil {
			wanted.issuer = callers
		}
		if wanted.at.IsZero() {
			wanted.at = now
		}
		if wanted.key == (mldsa.Parameters{}) {
			wanted.key = mldsa.MLDSA87()
		}
		certificate, err := createKeyed(&x509.Certificate{
			Subject:               pkix.Name{CommonName: "caller"},
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           wanted.usage,
			IsCA:                  wanted.ca,
			BasicConstraintsValid: wanted.ca,
		}, wanted.issuer, wanted.at, wanted.key)
		if err != nil {
			return nil, err
		}
		made = append(made, unfit{name: wanted.name, certificate: certificate})
	}
	return made, nil
}

func (t *target) refuses(ctx context.Context, config *tls.Config) (bool, error) {
	_, refusal, err := t.probe(ctx, config)
	return refusal != nil, err
}

func (k *Kit) certificates(ctx context.Context, results *report) error {
	unfit, err := unfitCertificates(k.callers, time.Now())
	if err != nil {
		return err
	}
	judged := func(name string, check func(name string) error) error {
		err := check(name)
		if errors.Is(err, errSilent) {
			results.broken(name, "the target neither answered nor closed a connection")
			return nil
		}
		return err
	}
	for _, shown := range unfit {
		if err := judged("a certificate "+shown.name+" is refused", func(name string) error {
			return k.refusal(ctx, results, name, &shown.certificate)
		}); err != nil {
			return err
		}
	}
	if err := errors.Join(
		judged("a connection with another key exchange group is refused", func(name string) error {
			return k.group(ctx, results, name)
		}),
		judged("a second connection does not resume the first", func(name string) error {
			return k.resumption(ctx, results, name, k.shown[callerCertificate], false)
		}),
		judged("a refused connection cannot be resumed", func(name string) error {
			return k.resumption(ctx, results, name, &unfit[0].certificate, true)
		}),
	); err != nil {
		return err
	}
	after, err := k.ask(ctx, "accepted")
	if err != nil {
		return err
	}
	k.judge(results, "a good token is still accepted", after, "")
	return nil
}

func (k *Kit) refusal(ctx context.Context, results *report, name string, certificate *tls.Certificate) error {
	setup := k.setup
	setup.Now = time.Now().Unix()
	good := setup.Attempt(casesAt(setup, setup.Now)["accepted"]).Request().Authorization
	got, err := k.target.call(ctx, good, certificate)
	switch {
	case !got.unanswered() && err != nil:
		return err
	case got.code == codes.DeadlineExceeded:
		results.broken(name, "the target did not close the connection")
		return nil
	case !got.unanswered():
		results.broken(name, "want no answer, got "+got.String())
		return nil
	}
	refused, err := k.target.refuses(ctx, k.target.presenting(certificate))
	if err != nil {
		return err
	}
	if !refused {
		results.broken(name, "the target opened a protocol session")
		return nil
	}
	results.kept(name)
	return nil
}

func (k *Kit) group(ctx context.Context, results *report, name string) error {
	config := k.target.presenting(k.shown[callerCertificate])
	config.CurvePreferences = []tls.CurveID{
		tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
	}
	state, refusal, err := k.target.probe(ctx, config)
	if err != nil {
		return err
	}
	if state.HandshakeComplete || refusal == nil {
		results.broken(name, "the target completed the handshake")
		return nil
	}
	results.kept(name)
	return nil
}

func (k *Kit) resumption(ctx context.Context, results *report, name string, certificate *tls.Certificate, mustRefuse bool) error {
	config := k.target.presenting(certificate)
	config.SessionTicketsDisabled = false
	config.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	if _, _, err := k.target.probe(ctx, config); err != nil {
		return err
	}
	second, refusal, err := k.target.probe(ctx, config)
	switch {
	case err != nil:
		return err
	case second.DidResume:
		results.broken(name, "the second connection resumed the first")
	case mustRefuse && refusal == nil:
		results.broken(name, "the second connection was accepted")
	case !mustRefuse && refusal != nil:
		results.broken(name, "the second connection failed")
	default:
		results.kept(name)
	}
	return nil
}
