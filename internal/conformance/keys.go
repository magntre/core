package conformance

import (
	"context"
	"crypto/mldsa"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/magntre/core/internal/tokencases"
	"github.com/magntre/core/token"
)

const (
	refetchWindow = 32 * time.Second
	registerAgain = 40 * time.Second
	unknownKeys   = 5
)

func (k *Kit) withoutKeys(ctx context.Context, results *report) error {
	if k.target.connect(ctx) != nil {
		fmt.Fprintln(results.out, "not tried: a call before the first key set, as the target accepted no connection yet")
		return nil
	}
	got, err := k.ask(ctx, "accepted")
	if err != nil {
		return err
	}
	k.judge(results, "a call before the first key set is refused", got, token.ReasonKeySetUnavailable)
	return nil
}

func (k *Kit) signedBy(ctx context.Context, key *mldsa.PrivateKey) (answer, error) {
	setup := k.setup
	setup.Now = time.Now().Unix()
	setup.Key, setup.KeyID = key, token.KeyID(key.PublicKey())
	attempt := setup.Attempt(tokencases.Table(setup)["accepted"])
	return k.confirmed(ctx, func() (answer, error) {
		return k.target.call(ctx, attempt.Request().Authorization, nil)
	})
}

func (k *Kit) keys(ctx context.Context, results *report, out io.Writer, since time.Time) error {
	next, err := newSigningKey()
	if err != nil {
		return err
	}
	if err := k.core.publish(k.setup.Key, next); err != nil {
		return err
	}
	if err := k.pauseUntil(ctx, out, since.Add(k.window), "until the target may fetch the keys again"); err != nil {
		return err
	}
	rotated, err := k.signedBy(ctx, next)
	if err != nil {
		return err
	}
	k.judge(results, "a token of a newly published key is accepted", rotated, "")

	fetches := k.core.fetchCount()
	for range unknownKeys {
		unknown, err := newSigningKey()
		if err != nil {
			return err
		}
		got, err := k.signedBy(ctx, unknown)
		if err != nil {
			return err
		}
		k.judge(results, "a token of an unpublished key is refused", got, token.ReasonUnknownKey)
	}
	name := "unknown keys do not each cause a fetch"
	if made := k.core.fetchCount() - fetches; made > 1 {
		results.broken(name, fmt.Sprintf("%d tokens caused %d fetches", unknownKeys, made))
		return nil
	}
	results.kept(name)
	return nil
}

func (k *Kit) registration(ctx context.Context, results *report, out io.Writer, since time.Time) error {
	made, at := k.core.registered()
	deadline := func() time.Time {
		if len(at) > 0 {
			return at[0].Add(k.again)
		}
		return since.Add(k.again)
	}
	if wait := time.Until(deadline()); len(at) < 2 && wait > 0 {
		fmt.Fprintf(out, "waiting up to %v for the target to register again\n", wait.Round(time.Second))
	}
	for len(at) < 2 && time.Now().Before(deadline()) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(k.poll):
		}
		made, at = k.core.registered()
	}
	if len(made) == 0 {
		results.broken("the target registers", "no registration arrived")
		return nil
	}
	results.kept("the target registers")
	name := "a registration names the target"
	if slices.ContainsFunc(made, func(one registration) bool { return one.target != k.config.Audience }) {
		results.broken(name, "it named another than the audience")
	} else {
		results.kept(name)
	}
	name = "a registration carries one credential"
	if slices.ContainsFunc(made, func(one registration) bool { return one.malformed || one.secret == one.certificate }) {
		results.broken(name, "want a secret or a certificate, and not both")
	} else {
		results.kept(name)
	}
	name = "the target registers again"
	if len(at) < 2 || at[1].Sub(at[0]) > k.again {
		results.broken(name, fmt.Sprintf("no second registration within %v of the first", k.again))
		return nil
	}
	results.kept(name)
	return nil
}

func (k *Kit) pauseUntil(ctx context.Context, out io.Writer, at time.Time, why string) error {
	wait := time.Until(at)
	if wait <= 0 {
		return nil
	}
	fmt.Fprintf(out, "waiting %v %s\n", wait.Round(time.Second), why)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}
