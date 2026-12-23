package server

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/token"
)

type tokenService struct {
	platformv1.UnimplementedTokenServiceServer
	minter Minter
	report *Reporter
}

func (s *tokenService) Mint(ctx context.Context, request *platformv1.MintRequest) (*platformv1.MintResponse, error) {
	identity, _ := ctx.Value(identityKey{}).(authn.Identity)
	asked := mint.Request{Target: request.GetTarget(), Tenant: request.GetTenant(), Methods: request.GetMethods()}
	minted, err := s.minter.Mint(identity, asked)
	if err != nil {
		return nil, s.refused(identity, asked, err)
	}
	s.report.minted(identity, asked, minted)
	return &platformv1.MintResponse{Token: minted.Token.Reveal(), ExpiresIn: int64(minted.ExpiresIn / time.Second)}, nil
}

func (s *tokenService) refused(identity authn.Identity, asked mint.Request, err error) error {
	refusal, found := errors.AsType[*mint.Refusal](err)
	if !found {
		s.report.failedMint(identity, err)
		return status.Error(codes.Internal, "internal error")
	}
	s.report.refusedMint(identity, asked, refusal)
	switch refusal.Reason {
	case mint.ReasonTargetNotGranted, mint.ReasonTenantNotGranted, mint.ReasonMethodNotGranted,
		mint.ReasonRestrictionNotEnforced:
		return status.Error(codes.PermissionDenied, "not granted")
	case mint.ReasonTargetNotRegistered:
		return status.Error(codes.Unavailable, "the target has not registered")
	case mint.ReasonTokenTooLarge:
		return status.Error(codes.InvalidArgument, "the token would be too large")
	case mint.ReasonRestrictedDifferently:
		return status.Error(codes.InvalidArgument, "the methods are restricted differently: ask for them apart")
	default:
		return status.Error(codes.InvalidArgument, "malformed request")
	}
}

type registryService struct {
	platformv1.UnimplementedRegistryServiceServer
	registry Registry
	report   *Reporter
}

func (s *registryService) List(ctx context.Context, _ *platformv1.ListRequest) (*platformv1.ListResponse, error) {
	identity, _ := ctx.Value(identityKey{}).(authn.Identity)
	response := &platformv1.ListResponse{}
	for _, target := range identity.Caller.Targets() {
		listed := &platformv1.Target{Name: target.Name, Address: target.Address}
		for _, grant := range target.Grants {
			methods := s.registry.Methods(target.Name, grant.Scopes)
			only := matchers(grant.Only)
			listed.Grants = append(listed.Grants, &platformv1.Grant{Tenants: grant.Tenants, Methods: methods, Only: only})
		}
		response.Targets = append(response.Targets, listed)
	}
	s.report.listed(identity, len(response.Targets))
	return response, nil
}

func matchers(rule token.Rule) []*platformv1.Matcher {
	var listed []*platformv1.Matcher
	for _, dimension := range slices.Sorted(maps.Keys(rule)) {
		matcher := rule[dimension]
		listed = append(listed, &platformv1.Matcher{Dimension: dimension, Equals: matcher.Equals, Prefix: matcher.Prefix})
	}
	return listed
}

func (s *registryService) Register(ctx context.Context, request *platformv1.RegisterRequest) (*platformv1.RegisterResponse, error) {
	identity, _ := ctx.Value(identityKey{}).(authn.Identity)
	var scopes []registry.Scope
	for _, scope := range request.GetScopes() {
		scopes = append(scopes, registry.Scope{Name: scope.GetName(), Methods: scope.GetMethods()})
	}
	var dimensions []registry.Dimension
	for _, dimension := range request.GetDimensions() {
		dimensions = append(dimensions, registry.Dimension{Name: dimension.GetName(), Methods: dimension.GetMethods()})
	}
	registration, err := s.registry.Register(identity.Caller.Name(), request.GetTarget(), scopes, dimensions)
	if err != nil {
		return nil, s.refused(identity, request.GetTarget(), err)
	}
	s.report.registered(identity, request.GetTarget(), registration)
	return &platformv1.RegisterResponse{IgnoredScopes: registration.Ignored}, nil
}

func (s *registryService) refused(identity authn.Identity, target string, err error) error {
	refusal, found := errors.AsType[*registry.Refusal](err)
	if !found {
		s.report.failedRegistration(identity, err)
		return status.Error(codes.Internal, "internal error")
	}
	s.report.refusedRegistration(identity, target, refusal)
	if refusal.Reason == registry.ReasonNotRegistrar {
		return status.Error(codes.PermissionDenied, "not granted")
	}
	return status.Error(codes.InvalidArgument, refusal.Error())
}

type keyService struct {
	platformv1.UnimplementedKeyServiceServer
	set string
}

func (s *keyService) GetKeys(context.Context, *platformv1.GetKeysRequest) (*platformv1.GetKeysResponse, error) {
	return &platformv1.GetKeysResponse{Jwks: s.set}, nil
}
