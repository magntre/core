package conformance

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/internal/tokencases"
	"github.com/magntre/core/token"
)

func nearTheAllowance() []string {
	return []string{
		"expired", "not yet valid", "expired within allowance", "early within allowance",
		"order: expired, issuer", "order: early, issuer",
	}
}

func baselineCases() []string {
	return []string{"accepted", "no authorization"}
}

func farFromTheAllowance(setup tokencases.Setup) map[string]tokencases.Case {
	at := func(from, to int64, issuer, want string) tokencases.Case {
		return tokencases.Case{Want: want, Change: func(a *tokencases.Attempt) {
			a.Claims["iat"], a.Claims["exp"], a.Claims["iss"] = setup.Now+from, setup.Now+to, issuer
		}}
	}
	expired, early := string(token.ReasonExpired), string(token.ReasonNotYetValid)
	other := setup.Issuer + "x"
	return map[string]tokencases.Case{
		"expired a while ago":                at(-150, -90, setup.Issuer, expired),
		"issued well ahead":                  at(90, 150, setup.Issuer, early),
		"just expired":                       at(-70, -10, setup.Issuer, ""),
		"issued a moment ahead":              at(10, 70, setup.Issuer, ""),
		"order: expired a while ago, issuer": at(-150, -90, other, expired),
		"order: issued well ahead, issuer":   at(90, 150, other, early),
	}
}

type sent struct {
	authorization []string
	certificate   certificateShown
	want          token.Reason
	otherTenant   bool
}

type certificateShown int

const (
	noCertificate certificateShown = iota
	callerCertificate
	otherCertificate
)

func overTheWire(setup tokencases.Setup, c tokencases.Case) (sent, bool) {
	a := setup.Attempt(c)
	want := token.Reason(c.Want)
	if a.KeySet != "default" || a.KeySetAge != 0 {
		return sent{}, false
	}
	if _, restricted := a.Claims["only"]; restricted && (want == "" || want == token.ReasonRestricted) {
		return sent{}, false
	}
	if a.Method != setup.Method {
		listed, _ := a.Claims["methods"].([]string)
		if want == "" || !slices.Equal(listed, []string{setup.Method}) || !syntax.IsMethodPath(a.Method) {
			return sent{}, false
		}
		a.Claims["methods"] = []string{a.Method}
	}
	made := sent{want: want, otherTenant: a.Claims["tenant"] != setup.Tenant}
	switch chains := a.Connection.VerifiedChains; {
	case len(chains) > 0 && bytes.Equal(chains[0][0].Raw, setup.Certificate):
		made.certificate = callerCertificate
	case len(chains) > 0:
		made.certificate = otherCertificate
	case len(a.Connection.PeerCertificates) > 0:
		return sent{}, false
	}
	made.authorization = a.Request().Authorization
	return made, !slices.ContainsFunc(made.authorization, unfitForAHeader)
}

func unfitForAHeader(value string) bool {
	return strings.TrimSpace(value) != value ||
		strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' })
}

func casesAt(setup tokencases.Setup, now int64) map[string]tokencases.Case {
	setup.Now = now
	table := tokencases.Table(setup)
	maps.Copy(table, farFromTheAllowance(setup))
	return table
}

func (k *Kit) cases(ctx context.Context, results *report) error {
	setup := k.setup
	left := append(nearTheAllowance(), baselineCases()...)
	for _, name := range slices.Sorted(maps.Keys(casesAt(setup, time.Now().Unix()))) {
		if slices.Contains(left, name) {
			continue
		}
		setup.Now = time.Now().Unix()
		c := casesAt(setup, setup.Now)[name]
		made, fits := overTheWire(setup, c)
		if !fits {
			results.leftOut++
			continue
		}
		got, err := k.confirmed(ctx, func() (answer, error) { return k.send(ctx, made) })
		if err != nil {
			return err
		}
		if made.want == "" && made.otherTenant && got.deniedByTheTarget() {
			results.unjudged("token: "+name, "the target denied its tenant and gave no reason")
			continue
		}
		k.judge(results, "token: "+name, got, made.want)
	}
	results.sentAll = true
	return nil
}

func (k *Kit) confirmed(ctx context.Context, call func() (answer, error)) (answer, error) {
	got, err := call()
	if got.unanswered() {
		if after, again := k.ask(ctx, "accepted"); again != nil || !after.accepted() {
			return got, err
		}
		got, err = call()
	}
	if got.unanswered() {
		return got, nil
	}
	return got, err
}
