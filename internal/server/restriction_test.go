package server

import (
	"context"
	"encoding/json/v2"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/magntre/core/gen/magntre/platform/v1"
	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/syntax"
)

func TestARestrictedGrantIsListedWithWhatItHoldsTo(t *testing.T) {
	type values = map[string]any
	grant := values{"target": "records", "tenants": []string{"tenant-a"}, "scopes": []string{"reading"}}
	restricted := values{
		"target": "records", "tenants": []string{"tenant-b"}, "scopes": []string{"reading"},
		"only": values{"example.name": values{"prefix": []string{"a."}}, "example.kind": values{"equals": []string{"y", "x"}}},
	}
	file, err := json.Marshal(values{
		"issuer": "core.example",
		"targets": []any{
			values{"name": "records", "address": "records.internal:8443", "registeredBy": "importer", "scopes": []string{"reading"}},
		},
		"callers": []any{
			values{"name": "importer", "secrets": []string{syntax.SHA384([]byte("secret"))}, "grants": []any{grant, restricted}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	caller, found := loaded.Caller("importer")
	if !found {
		t.Fatal("no caller")
	}
	report, _, _ := newReporter(t)
	service := &registryService{registry: registry.New(loaded.Declarations()), report: report}

	answer, err := service.List(context.WithValue(t.Context(), identityKey{}, authn.Identity{Caller: caller}), &platformv1.ListRequest{})

	if err != nil {
		t.Fatal(err)
	}
	want := &platformv1.ListResponse{Targets: []*platformv1.Target{{
		Name: "records", Address: "records.internal:8443",
		Grants: []*platformv1.Grant{
			{Tenants: []string{"tenant-a"}},
			{Tenants: []string{"tenant-b"}, Only: []*platformv1.Matcher{
				{Dimension: "example.kind", Equals: []string{"x", "y"}},
				{Dimension: "example.name", Prefix: []string{"a."}},
			}},
		},
	}}}
	if !proto.Equal(answer, want) {
		t.Errorf("List = %v", answer)
	}
}

func TestARefusalForARestrictionSaysWhatTheCallerCanDo(t *testing.T) {
	for reason, want := range map[mint.Reason]struct {
		code    codes.Code
		message string
		logged  string
	}{
		mint.ReasonRestrictedDifferently: {
			codes.InvalidArgument, "the methods are restricted differently: ask for them apart",
			`"reason":"RESTRICTED_DIFFERENTLY, methods[1]"`,
		},
		mint.ReasonRestrictionNotEnforced: {
			codes.PermissionDenied, "not granted",
			`"reason":"RESTRICTION_NOT_ENFORCED, methods[1], dimension example.name"`,
		},
	} {
		report, logs, _ := newReporter(t)
		service := &tokenService{report: report}
		refusal := &mint.Refusal{Reason: reason, Position: 1, Dimension: "example.name"}

		err := service.refused(authn.Identity{Caller: &policy.Caller{}}, mint.Request{Target: "records"}, refusal)

		if status.Code(err) != want.code || status.Convert(err).Message() != want.message {
			t.Errorf("%s: %v", reason, err)
		}
		if !strings.Contains(logs.String(), want.logged) {
			t.Errorf("%s: %s", reason, logs.String())
		}
	}
}

func TestARestrictedTokenIsLoggedWithItsDimensions(t *testing.T) {
	report, logs, _ := newReporter(t)
	identity := authn.Identity{Caller: &policy.Caller{}}

	report.minted(identity, mint.Request{Target: "records"}, mint.Minted{Dimensions: []string{"example.name"}})
	report.minted(identity, mint.Request{Target: "records"}, mint.Minted{})

	if got := strings.Count(logs.String(), `"dimensions":["example.name"]`); got != 1 || strings.Count(logs.String(), `"dimensions"`) != 1 {
		t.Error(logs.String())
	}
}
