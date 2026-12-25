package conformance

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/magntre/core/internal/certs"
	"github.com/magntre/core/token"
)

const (
	callTimeout  = 10 * time.Second
	reasonHeader = "magntre-token-reason"

	clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
)

var errSilent = errors.New("conformance: the target neither answered nor closed a connection")

var reasonShape = regexp.MustCompile(`^[A-Z_]{1,40}$`)

type Dialer func(ctx context.Context) (net.Conn, error)

type target struct {
	address  string
	method   string
	tls      *tls.Config
	dial     Dialer
	patience time.Duration
}

func newTarget(address, method string, authorities *x509.CertPool, dial Dialer) (*target, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, fmt.Errorf("conformance: %q is not the host and port of a target", address)
	}
	return &target{address: address, method: method, dial: dial, patience: callTimeout, tls: &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		SessionTicketsDisabled: true,
		RootCAs:                authorities,
		ServerName:             host,
		NextProtos:             []string{"h2"},
		VerifyConnection:       checkTarget,
	}}, nil
}

func checkTarget(connection tls.ConnectionState) error {
	refused := errors.New("the target's certificate is not verified")
	for _, chain := range connection.VerifiedChains {
		if refused = certs.CheckServerChain(chain); refused == nil {
			return nil
		}
	}
	return refused
}

func (t *target) presenting(certificate *tls.Certificate) *tls.Config {
	config := t.tls.Clone()
	if certificate != nil {
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
	}
	return config
}

func (t *target) probe(ctx context.Context, config *tls.Config) (state tls.ConnectionState, refusal, err error) {
	ctx, cancel := context.WithTimeout(ctx, t.patience)
	defer cancel()
	raw, err := t.dial(ctx)
	if err != nil {
		return tls.ConnectionState{}, nil, err
	}
	connection := tls.Client(raw, config)
	defer func() { _ = connection.Close() }()
	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return tls.ConnectionState{}, nil, err
	}
	if refusal = connection.HandshakeContext(ctx); refusal == nil {
		_, refusal = connection.Write([]byte(clientPreface))
	}
	if refusal == nil {
		_, refusal = io.ReadFull(connection, make([]byte, 1))
	}
	var slow net.Error
	if errors.As(refusal, &slow) && slow.Timeout() {
		return tls.ConnectionState{}, nil, fmt.Errorf("%w: %w", errSilent, refusal)
	}
	return connection.ConnectionState(), refusal, nil
}

func (t *target) connect(ctx context.Context) error {
	_, refusal, err := t.probe(ctx, t.tls)
	return errors.Join(err, refusal)
}

type answer struct {
	code   codes.Code
	reason string
}

func (a answer) accepted() bool {
	switch a.code {
	case codes.OK, codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.FailedPrecondition, codes.OutOfRange:
		return a.reason == ""
	}
	return false
}

func (a answer) deniedByTheTarget() bool {
	return a.code == codes.PermissionDenied && a.reason == ""
}

func (a answer) unanswered() bool {
	switch a.code {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		return a.reason == ""
	}
	return false
}

func (a answer) String() string {
	switch {
	case a.reason == "":
		return a.code.String() + " without a reason"
	case !reasonShape.MatchString(a.reason):
		return a.code.String() + " with a reason that is not one"
	}
	return a.code.String() + " " + a.reason
}

func statusOf(reason token.Reason) codes.Code {
	switch reason {
	case token.ReasonKeySetUnavailable:
		return codes.Unavailable
	case token.ReasonMethodNotListed, token.ReasonRestrictionNotEnforced, token.ReasonRestricted:
		return codes.PermissionDenied
	}
	return codes.Unauthenticated
}

func (t *target) noAnswer(ctx context.Context, code codes.Code) error {
	ended := fmt.Errorf("conformance: a call to the target ended with %v and no reason, so the check could not be made", code)
	if err := t.connect(ctx); err != nil {
		return fmt.Errorf("%w; connecting to it again failed: %w", ended, err)
	}
	return ended
}

func (t *target) call(ctx context.Context, authorization []string, certificate *tls.Certificate) (answer, error) {
	connection, err := grpc.NewClient("passthrough:///"+t.address,
		grpc.WithTransportCredentials(credentials.NewTLS(t.presenting(certificate))),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return t.dial(ctx) }))
	if err != nil {
		return answer{}, fmt.Errorf("conformance: the client of the target: %w", err)
	}
	defer func() { _ = connection.Close() }()
	run := ctx
	ctx, cancel := context.WithTimeout(ctx, t.patience)
	defer cancel()
	for _, value := range authorization {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", value)
	}
	var trailer metadata.MD
	err = connection.Invoke(ctx, t.method, &emptypb.Empty{}, &emptypb.Empty{}, grpc.Trailer(&trailer))
	got := answer{code: status.Code(err)}
	if values := trailer.Get(reasonHeader); len(values) > 0 {
		got.reason = values[0]
	}
	if got.code == codes.Unimplemented && got.reason == "" {
		return got, fmt.Errorf("conformance: the target has no unary method %s", t.method)
	}
	if got.unanswered() {
		return got, t.noAnswer(run, got.code)
	}
	return got, nil
}
