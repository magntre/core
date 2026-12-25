package conformance

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/tlsprofile"
	"github.com/magntre/core/token"
)

const (
	maxRequestBytes = 16 << 10
	secretWord      = "Secret "
	secretLength    = 43
)

type registration struct {
	target      string
	secret      bool
	malformed   bool
	certificate bool
}

type core struct {
	platformv1.UnimplementedKeyServiceServer
	platformv1.UnimplementedRegistryServiceServer

	key    *mldsa.PrivateKey
	set    string
	tls    *tls.Config
	served chan struct{}
	once   sync.Once

	mutex         sync.Mutex
	registrations []registration
}

func newCore(host string, trust authorities, now time.Time) (*core, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("conformance: the signing key: %w", err)
	}
	set, err := token.EncodeKeySet(key.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("conformance: the key set: %w", err)
	}
	certificate, err := trust.core.server(host, now)
	if err != nil {
		return nil, err
	}
	config, err := tlsprofile.Server(certificate, trust.callers.pool())
	if err != nil {
		return nil, fmt.Errorf("conformance: the TLS settings of the core: %w", err)
	}
	config.ClientAuth = tls.RequestClientCert
	config.ClientCAs = nil
	config.VerifyConnection = nil
	return &core{
		key:    key,
		set:    string(set),
		tls:    config,
		served: make(chan struct{}),
	}, nil
}

func (c *core) serve(ctx context.Context, listener net.Listener) error {
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(c.tls)), grpc.MaxRecvMsgSize(maxRequestBytes))
	platformv1.RegisterKeyServiceServer(server, c)
	platformv1.RegisterRegistryServiceServer(server, c)
	stop := context.AfterFunc(ctx, server.Stop)
	defer stop()
	if err := server.Serve(listener); err != nil && ctx.Err() == nil {
		return fmt.Errorf("conformance: the core: %w", err)
	}
	return nil
}

func (c *core) fetched() <-chan struct{} {
	return c.served
}

func (c *core) registered() []registration {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return slices.Clone(c.registrations)
}

func (c *core) GetKeys(context.Context, *platformv1.GetKeysRequest) (*platformv1.GetKeysResponse, error) {
	c.once.Do(func() { close(c.served) })
	return &platformv1.GetKeysResponse{Jwks: c.set}, nil
}

func (c *core) Register(ctx context.Context, request *platformv1.RegisterRequest) (*platformv1.RegisterResponse, error) {
	made := registration{target: request.GetTarget()}
	if values := metadata.ValueFromIncomingContext(ctx, "authorization"); len(values) > 0 {
		made.secret = len(values) == 1 && isSecret(values[0])
		made.malformed = !made.secret
	}
	if caller, found := peer.FromContext(ctx); found {
		if secured, ok := caller.AuthInfo.(credentials.TLSInfo); ok {
			made.certificate = len(secured.State.PeerCertificates) > 0
		}
	}
	c.record(made)
	if made.malformed || made.secret == made.certificate {
		return nil, status.Error(codes.Unauthenticated, "the credential is refused")
	}
	return &platformv1.RegisterResponse{}, nil
}

func (c *core) record(made registration) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.registrations = append(c.registrations, made)
}

func isSecret(value string) bool {
	secret, found := strings.CutPrefix(value, secretWord)
	if !found || len(secret) != secretLength {
		return false
	}
	_, ok := syntax.DecodeBase64(secret)
	return ok
}
