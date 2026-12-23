package server

import (
	"context"
	"crypto/tls"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/authn"
)

type identityKey struct{}

type gate struct {
	authenticator Authenticator
	report        *Reporter
}

func (g *gate) unary(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if info.FullMethod == platformv1.KeyService_GetKeys_FullMethodName {
		return handler(ctx, request)
	}
	identity, err := g.authenticate(ctx)
	if err != nil {
		g.report.refusedCredential(remote(ctx), err)
		return nil, status.Error(codes.Unauthenticated, "the credential is refused")
	}
	return handler(context.WithValue(ctx, identityKey{}, identity), request)
}

func (g *gate) stream(any, grpc.ServerStream, *grpc.StreamServerInfo, grpc.StreamHandler) error {
	return status.Error(codes.Unimplemented, "streams are not served")
}

func (g *gate) authenticate(ctx context.Context) (authn.Identity, error) {
	var connection tls.ConnectionState
	if caller, found := peer.FromContext(ctx); found {
		if secured, ok := caller.AuthInfo.(credentials.TLSInfo); ok {
			connection = secured.State
		}
	}
	return g.authenticator.Authenticate(connection, metadata.ValueFromIncomingContext(ctx, "authorization"))
}

func remote(ctx context.Context) net.Addr {
	if caller, found := peer.FromContext(ctx); found {
		return caller.Addr
	}
	return nil
}
