package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/net/netutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/serverfiles"
)

const (
	maxRequestBytes = 16 << 10
	maxHeaderBytes  = 8 << 10
	maxStreams      = 100
	maxConnections  = 256
	connectTimeout  = 10 * time.Second
	maxIdle         = 5 * time.Minute
	maxAge          = 30 * time.Minute
	maxAgeGrace     = 30 * time.Second
	expiryEvery     = 24 * time.Hour
)

type Authenticator interface {
	Authenticate(connection tls.ConnectionState, authorization []string) (authn.Identity, error)
}

type Minter interface {
	Mint(identity authn.Identity, request mint.Request) (mint.Minted, error)
}

type Registry interface {
	Register(caller, target string, scopes []registry.Scope, dimensions []registry.Dimension) (registry.Registration, error)
	Methods(target string, scopes []string) []string
}

type Settings struct {
	TLS      *tls.Config
	KeySet   []byte
	KeyIDs   []string
	Expiries []serverfiles.Expiry
	Drain    time.Duration
}

type Server struct {
	grpc     *grpc.Server
	report   *Reporter
	keyIDs   []string
	expiries []serverfiles.Expiry
	drain    time.Duration
}

func New(settings Settings, authenticator Authenticator, minter Minter, targets Registry, report *Reporter) (*Server, error) {
	if settings.TLS == nil || len(settings.KeySet) == 0 || len(settings.KeyIDs) == 0 || settings.Drain <= 0 {
		return nil, errors.New("server: a server needs TLS settings, a key set, its key ids and a drain time")
	}
	if authenticator == nil || minter == nil || targets == nil || report == nil {
		return nil, errors.New("server: a server needs an authenticator, a minter, a registry and a reporter")
	}
	gate := &gate{authenticator: authenticator, report: report}
	served := grpc.NewServer(
		grpc.Creds(reportingCredentials{credentials.NewTLS(settings.TLS), report}),
		grpc.UnaryInterceptor(gate.unary),
		grpc.StreamInterceptor(gate.stream),
		grpc.MaxRecvMsgSize(maxRequestBytes),
		grpc.MaxHeaderListSize(maxHeaderBytes),
		grpc.MaxConcurrentStreams(maxStreams),
		grpc.ConnectionTimeout(connectTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle:     maxIdle,
			MaxConnectionAge:      maxAge,
			MaxConnectionAgeGrace: maxAgeGrace,
		}),
	)
	platformv1.RegisterTokenServiceServer(served, &tokenService{minter: minter, report: report})
	platformv1.RegisterKeyServiceServer(served, &keyService{set: string(settings.KeySet)})
	platformv1.RegisterRegistryServiceServer(served, &registryService{registry: targets, report: report})
	return &Server{
		grpc:     served,
		report:   report,
		keyIDs:   settings.KeyIDs,
		expiries: settings.Expiries,
		drain:    settings.Drain,
	}, nil
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	s.report.started(listener.Addr(), s.keyIDs)

	var watching sync.WaitGroup
	defer watching.Wait()
	watched, unwatch := context.WithCancel(ctx)
	defer unwatch()
	watching.Go(func() {
		every(watched, expiryEvery, func() { s.report.expiring(s.expiries) })
	})

	cancel := context.AfterFunc(ctx, s.stop)
	defer cancel()
	err := s.grpc.Serve(netutil.LimitListener(listener, maxConnections))
	if errors.Is(err, grpc.ErrServerStopped) {
		return nil
	}
	return err
}

func (s *Server) stop() {
	force := time.AfterFunc(s.drain, s.grpc.Stop)
	defer force.Stop()
	s.grpc.GracefulStop()
}

func every(ctx context.Context, period time.Duration, do func()) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		do()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
