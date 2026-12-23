package server

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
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
	case mint.ReasonTargetNotGranted, mint.ReasonTenantNotGranted, mint.ReasonMethodNotGranted:
		return status.Error(codes.PermissionDenied, "not granted")
	case mint.ReasonTokenTooLarge:
		return status.Error(codes.InvalidArgument, "the token would be too large")
	default:
		return status.Error(codes.InvalidArgument, "malformed request")
	}
}

type registryService struct {
	platformv1.UnimplementedRegistryServiceServer
	report *Reporter
}

func (s *registryService) List(ctx context.Context, _ *platformv1.ListRequest) (*platformv1.ListResponse, error) {
	identity, _ := ctx.Value(identityKey{}).(authn.Identity)
	response := &platformv1.ListResponse{}
	for _, target := range identity.Caller.Targets() {
		listed := &platformv1.Target{Name: target.Name, Address: target.Address}
		for _, grant := range target.Grants {
			listed.Grants = append(listed.Grants, &platformv1.Grant{Tenants: grant.Tenants, Methods: grant.Methods})
		}
		response.Targets = append(response.Targets, listed)
	}
	s.report.listed(identity, len(response.Targets))
	return response, nil
}

type keyService struct {
	platformv1.UnimplementedKeyServiceServer
	set string
}

func (s *keyService) GetKeys(context.Context, *platformv1.GetKeysRequest) (*platformv1.GetKeysResponse, error) {
	return &platformv1.GetKeysResponse{Jwks: s.set}, nil
}
