package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/serverfiles"
)

type clock struct{ now time.Time }

func (c *clock) read() time.Time { return c.now }

func newReporter(t *testing.T) (*Reporter, *buffer, *clock) {
	t.Helper()
	logs, at := &buffer{}, &clock{time.Date(2030, time.June, 1, 12, 0, 0, 0, time.UTC)}
	report, err := NewReporter(slog.New(slog.NewJSONHandler(logs, nil)), at.read)
	if err != nil {
		t.Fatal(err)
	}
	return report, logs, at
}

func TestRefusalsAnyoneCanCauseAreLimitedByReason(t *testing.T) {
	report, logs, at := newReporter(t)
	from := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}

	for range linesPerSecond + 5 {
		report.refusedCredential(from, &authn.Refusal{Reason: authn.ReasonNoCredential})
	}
	report.refusedCredential(nil, &authn.Refusal{Reason: authn.ReasonUnknownSecret})
	report.failedHandshake(from, errors.New("refused"))

	if got := strings.Count(logs.String(), "NO_CREDENTIAL"); got != linesPerSecond {
		t.Errorf("%d lines of one reason", got)
	}
	if !strings.Contains(logs.String(), "UNKNOWN_SECRET") || !strings.Contains(logs.String(), "handshake failed") {
		t.Errorf("one reason hid another: %s", logs.String())
	}
	if strings.Contains(logs.String(), "suppressed") || !strings.Contains(logs.String(), `"remote":"192.0.2.1:4000"`) {
		t.Error(logs.String())
	}

	at.now = at.now.Add(time.Second)
	report.refusedCredential(from, &authn.Refusal{Reason: authn.ReasonNoCredential})

	if !strings.Contains(logs.String(), `"suppressed":5`) {
		t.Error(logs.String())
	}
}

func TestHandshakeLines(t *testing.T) {
	report, logs, _ := newReporter(t)

	report.failedHandshake(nil, io.EOF)
	if logs.String() != "" {
		t.Errorf("a connection closed without a word: %s", logs.String())
	}
	report.failedHandshake(nil, errors.New(strings.Repeat("a", maxHandshakeError)+"tail"))
	if !strings.Contains(logs.String(), "aaaa") || strings.Contains(logs.String(), "tail") {
		t.Error(logs.String())
	}
}

func TestExpiryIsAWarningWhenNear(t *testing.T) {
	report, logs, at := newReporter(t)

	report.expiring([]serverfiles.Expiry{
		{Place: "server.certificate[0]", At: at.now.Add(expiryWarning - time.Hour)},
		{Place: "server.certificate[1]", At: at.now.Add(expiryWarning + time.Hour)},
	})

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"level":"WARN"`) || !strings.Contains(lines[1], `"level":"INFO"`) {
		t.Error(lines)
	}
}

func TestEveryRunsAtOnceAndThenEachPeriod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var runs int
		go every(ctx, time.Hour, func() { runs++ })

		synctest.Sleep(time.Hour + time.Minute)
		cancel()
		synctest.Wait()

		if runs != 2 {
			t.Errorf("%d runs", runs)
		}
	})
}

type failing struct{}

func (failing) Mint(authn.Identity, mint.Request) (mint.Minted, error) {
	return mint.Minted{}, errors.New("the key is gone")
}

func TestAMintThatFailsSaysNothingToTheCaller(t *testing.T) {
	report, logs, _ := newReporter(t)
	service := &tokenService{minter: failing{}, report: report}
	ctx := context.WithValue(t.Context(), identityKey{}, authn.Identity{Caller: &policy.Caller{}})

	_, err := service.Mint(ctx, &platformv1.MintRequest{})

	if status.Code(err) != codes.Internal || status.Convert(err).Message() != "internal error" {
		t.Error(err)
	}
	if !strings.Contains(logs.String(), "the key is gone") || !strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Error(logs.String())
	}
}

func TestAMintRefusalLogsOnlyWhatTheConfigurationHolds(t *testing.T) {
	asked := mint.Request{Target: "named-target", Tenant: "named-tenant"}
	for reason, test := range map[mint.Reason]struct {
		code           codes.Code
		target, tenant bool
	}{
		mint.ReasonTargetNotGranted: {codes.PermissionDenied, false, false},
		mint.ReasonTenantNotGranted: {codes.PermissionDenied, true, false},
		mint.ReasonMethodNotGranted: {codes.PermissionDenied, true, true},
		mint.ReasonTokenTooLarge:    {codes.InvalidArgument, true, true},

		mint.ReasonRestrictedDifferently:  {codes.InvalidArgument, true, true},
		mint.ReasonRestrictionNotEnforced: {codes.PermissionDenied, true, true},
		mint.ReasonMalformedTarget:        {codes.InvalidArgument, false, false},
	} {
		report, logs, _ := newReporter(t)
		service := &tokenService{report: report}

		err := service.refused(authn.Identity{Caller: &policy.Caller{}}, asked, &mint.Refusal{Reason: reason})

		if status.Code(err) != test.code {
			t.Errorf("%s: %v", reason, err)
		}
		if strings.Contains(logs.String(), "named-target") != test.target || strings.Contains(logs.String(), "named-tenant") != test.tenant {
			t.Errorf("%s: %s", reason, logs.String())
		}
	}
}

func TestACallerWithoutAGrantIsListedNothing(t *testing.T) {
	report, logs, _ := newReporter(t)
	service := &registryService{report: report}
	ctx := context.WithValue(t.Context(), identityKey{}, authn.Identity{Caller: &policy.Caller{}})

	answer, err := service.List(ctx, &platformv1.ListRequest{})

	if err != nil || len(answer.GetTargets()) != 0 {
		t.Error(answer, err)
	}
	if !strings.Contains(logs.String(), `"targets":0`) {
		t.Error(logs.String())
	}
}

func TestStreamsAreRefused(t *testing.T) {
	if err := (&gate{}).stream(nil, nil, nil, nil); status.Code(err) != codes.Unimplemented {
		t.Error(err)
	}
}
