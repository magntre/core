package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/serverfiles"
	"github.com/magntre/core/internal/syntax"
)

const (
	linesPerSecond    = 10
	maxHandshakeError = 200
	expiryWarning     = 30 * 24 * time.Hour
)

type window struct {
	start   time.Time
	written int
	dropped int
}

type Reporter struct {
	log     *slog.Logger
	now     func() time.Time
	mutex   sync.Mutex
	windows map[string]window
}

func NewReporter(log *slog.Logger, now func() time.Time) (*Reporter, error) {
	if log == nil || now == nil {
		return nil, errors.New("server: a reporter needs a logger and a clock")
	}
	return &Reporter{log: log, now: now, windows: map[string]window{}}, nil
}

func (r *Reporter) started(address net.Addr, keyIDs []string) {
	r.write(slog.LevelInfo, "serving",
		slog.String("address", address.String()),
		slog.String("signingKey", keyIDs[0]),
		slog.Any("publishedKeys", keyIDs))
}

func (r *Reporter) ConfigurationRead(digest string, targets, callers int) {
	r.write(slog.LevelInfo, "configuration read",
		slog.String("sha384", digest),
		slog.Int("targets", targets),
		slog.Int("callers", callers))
}

func (r *Reporter) ConfigurationReloaded(digest string, targets, callers int, dropped []string) {
	attributes := []slog.Attr{
		slog.String("sha384", digest),
		slog.Int("targets", targets),
		slog.Int("callers", callers),
		slog.String("notRead", "certificates and keys, which take a restart"),
	}
	if len(dropped) > 0 {
		attributes = append(attributes, slog.Any("droppedRegistrations", dropped))
	}
	r.write(slog.LevelInfo, "configuration reloaded", attributes...)
}

func (r *Reporter) ConfigurationRefused(digest string, err error) {
	attributes := []slog.Attr{slog.String("error", err.Error())}
	if digest != "" {
		attributes = append(attributes, slog.String("sha384", digest))
	}
	r.write(slog.LevelError, "configuration refused", attributes...)
}

func (r *Reporter) expiring(expiries []serverfiles.Expiry) {
	for _, expiry := range expiries {
		level := slog.LevelInfo
		if expiry.At.Sub(r.now()) < expiryWarning {
			level = slog.LevelWarn
		}
		r.write(level, "certificate expiry",
			slog.String("certificate", expiry.Place),
			slog.Time("expires", expiry.At.UTC()))
	}
}

func (r *Reporter) minted(identity authn.Identity, asked mint.Request, minted mint.Minted) {
	attributes := []slog.Attr{
		slog.String("caller", identity.Caller.Name()),
		slog.String("target", asked.Target),
		slog.String("tenant", asked.Tenant),
		slog.String("jti", minted.ID),
		slog.Int64("lifetimeSeconds", int64(minted.ExpiresIn/time.Second)),
	}
	if len(minted.Dimensions) > 0 {
		attributes = append(attributes, slog.Any("dimensions", minted.Dimensions))
	}
	if !identity.CertificateNotAfter.IsZero() {
		attributes = append(attributes, slog.Time("certificateExpires", identity.CertificateNotAfter.UTC()))
	}
	r.write(slog.LevelInfo, "token minted", attributes...)
}

func (r *Reporter) refusedMint(identity authn.Identity, asked mint.Request, refusal *mint.Refusal) {
	attributes := []slog.Attr{
		slog.String("caller", identity.Caller.Name()),
		slog.String("reason", refusal.Error()),
	}
	switch refusal.Reason {
	case mint.ReasonTenantNotGranted:
		attributes = append(attributes, slog.String("target", asked.Target))
	case mint.ReasonMethodNotGranted, mint.ReasonTokenTooLarge, mint.ReasonTargetNotRegistered,
		mint.ReasonRestrictedDifferently, mint.ReasonRestrictionNotEnforced:
		attributes = append(attributes, slog.String("target", asked.Target), slog.String("tenant", asked.Tenant))
	}
	r.write(slog.LevelWarn, "mint refused", attributes...)
}

func (r *Reporter) failedMint(identity authn.Identity, err error) {
	r.write(slog.LevelError, "mint failed",
		slog.String("caller", identity.Caller.Name()),
		slog.String("error", err.Error()))
}

func (r *Reporter) listed(identity authn.Identity, targets int) {
	r.write(slog.LevelInfo, "registry listed",
		slog.String("caller", identity.Caller.Name()),
		slog.Int("targets", targets))
}

func (r *Reporter) registered(identity authn.Identity, target string, registration registry.Registration) {
	caller, named := slog.String("caller", identity.Caller.Name()), slog.String("target", target)
	if registration.First {
		r.write(slog.LevelInfo, "target registered", caller, named)
	}
	r.changed("scope", caller, named, registration.Scopes)
	r.changed("dimension", caller, named, registration.Dimensions)
	if len(registration.Ignored) > 0 {
		r.write(slog.LevelWarn, "scopes ignored", caller, named, slog.Any("scopes", registration.Ignored))
	}
}

func (r *Reporter) changed(kind string, caller, target slog.Attr, changes []registry.Change) {
	for _, change := range changes {
		r.write(slog.LevelInfo, kind+" changed", caller, target,
			slog.String(kind, change.Name),
			slog.Any("added", change.Added),
			slog.Any("removed", change.Removed))
	}
}

func (r *Reporter) refusedRegistration(identity authn.Identity, target string, refusal *registry.Refusal) {
	attributes := []slog.Attr{
		slog.String("caller", identity.Caller.Name()),
		slog.String("reason", refusal.Error()),
	}
	if syntax.IsIdentity(target) {
		attributes = append(attributes, slog.String("target", target))
	}
	r.write(slog.LevelWarn, "registration refused", attributes...)
}

func (r *Reporter) failedRegistration(identity authn.Identity, err error) {
	r.write(slog.LevelError, "registration failed",
		slog.String("caller", identity.Caller.Name()),
		slog.String("error", err.Error()))
}

func (r *Reporter) refusedCredential(from net.Addr, err error) {
	reason := "UNKNOWN"
	if refusal, found := errors.AsType[*authn.Refusal](err); found {
		reason = string(refusal.Reason)
	}
	r.limited(reason, "credential refused", from, slog.String("reason", err.Error()))
}

func (r *Reporter) failedHandshake(from net.Addr, err error) {
	if errors.Is(err, io.EOF) {
		return
	}
	text := err.Error()
	r.limited("HANDSHAKE", "handshake failed", from, slog.String("error", text[:min(len(text), maxHandshakeError)]))
}

func (r *Reporter) limited(reason, message string, from net.Addr, detail slog.Attr) {
	dropped, allowed := r.allow(reason)
	if !allowed {
		return
	}
	attributes := []slog.Attr{detail}
	if from != nil {
		attributes = append(attributes, slog.String("remote", from.String()))
	}
	if dropped > 0 {
		attributes = append(attributes, slog.Int("suppressed", dropped))
	}
	r.write(slog.LevelWarn, message, attributes...)
}

func (r *Reporter) allow(reason string) (dropped int, allowed bool) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	current, now := r.windows[reason], r.now()
	if now.Sub(current.start) >= time.Second {
		dropped = current.dropped
		current = window{start: now}
	}
	allowed = current.written < linesPerSecond
	if allowed {
		current.written++
	} else {
		current.dropped++
	}
	r.windows[reason] = current
	return dropped, allowed
}

func (r *Reporter) write(level slog.Level, message string, attributes ...slog.Attr) {
	r.log.LogAttrs(context.Background(), level, message, attributes...)
}

type reportingCredentials struct {
	credentials.TransportCredentials
	report *Reporter
}

func (c reportingCredentials) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	secured, info, err := c.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		c.report.failedHandshake(raw.RemoteAddr(), err)
	}
	return secured, info, err
}
