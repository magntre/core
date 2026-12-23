package mint_test

import (
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/token"
)

type values = map[string]any

func named(equals ...string) values {
	return values{"example.name": values{"equals": equals}}
}

func rule(equals ...string) token.Rule {
	return token.Rule{"example.name": {Equals: equals}}
}

func granting(scope string, only values) values {
	grant := values{"target": "records", "tenants": []string{"tenant-a"}, "scopes": []string{scope}}
	if only != nil {
		grant["only"] = only
	}
	return grant
}

func enforcing(dimension string, methods ...string) registry.Dimension {
	return registry.Dimension{Name: dimension, Methods: methods}
}

func holding(t *testing.T, signer mint.Signer, dimensions []registry.Dimension, grants ...values) (*mint.Minter, authn.Identity) {
	t.Helper()
	file, err := json.Marshal(values{
		"issuer": issuer,
		"targets": []any{
			values{"name": "records", "address": "records.internal:8443", "registeredBy": "caller", "scopes": []string{"read", "write"}},
		},
		"callers": []any{
			values{"name": "caller", "secrets": []string{syntax.SHA384([]byte("secret"))}, "grants": grants},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	targets := registry.New(loaded.Declarations())
	scopes := []registry.Scope{{Name: "read", Methods: []string{get, list}}, {Name: "write", Methods: []string{put}}}
	if _, err := targets.Register("caller", "records", scopes, dimensions); err != nil {
		t.Fatal(err)
	}
	made, err := mint.New(issuer, signer, targets, clock)
	if err != nil {
		t.Fatal(err)
	}
	caller, found := loaded.Caller("caller")
	if !found {
		t.Fatal("no caller")
	}
	return made, authn.Identity{Caller: caller}
}

func TestMintsWhatTheGrantsHoldTheCallerTo(t *testing.T) {
	everywhere := []registry.Dimension{enforcing("example.name", get, list, put), enforcing("example.kind", get, list, put)}
	both := values{"example.name": values{"equals": []string{"a"}}, "example.kind": values{"equals": []string{"x"}}}

	for name, test := range map[string]struct {
		dimensions []registry.Dimension
		grants     []values
		methods    []string
		only       []token.Rule
		refused    mint.Refusal
	}{
		"one restricted grant": {
			everywhere, []values{granting("read", named("b", "a", "b"))}, []string{get, list},
			[]token.Rule{rule("a", "b")}, mint.Refusal{},
		},
		"an unrestricted grant of the same method": {
			nil, []values{granting("read", named("a")), granting("read", nil)}, []string{get}, nil, mint.Refusal{},
		},
		"two restricted grants of one method": {
			everywhere, []values{granting("read", named("b")), granting("read", named("a"))}, []string{get},
			[]token.Rule{rule("a"), rule("b")}, mint.Refusal{},
		},
		"methods restricted alike by two grants": {
			everywhere, []values{granting("read", named("a", "b")), granting("write", named("b", "a"))}, []string{get, put},
			[]token.Rule{rule("a", "b")}, mint.Refusal{},
		},
		"an unrestricted method asked alone": {
			nil, []values{granting("read", nil), granting("write", named("a"))}, []string{get}, nil, mint.Refusal{},
		},
		"the restricted method asked alone": {
			everywhere, []values{granting("read", nil), granting("write", named("a"))}, []string{put},
			[]token.Rule{rule("a")}, mint.Refusal{},
		},
		"one method restricted and one not": {
			everywhere, []values{granting("read", nil), granting("write", named("a"))}, []string{get, put},
			nil, mint.Refusal{Reason: mint.ReasonRestrictedDifferently, Position: 1},
		},
		"methods restricted differently": {
			everywhere, []values{granting("read", named("a")), granting("write", named("b"))}, []string{get, list, put},
			nil, mint.Refusal{Reason: mint.ReasonRestrictedDifferently, Position: 2},
		},
		"a dimension that no method enforces": {
			nil, []values{granting("read", named("a"))}, []string{get},
			nil, mint.Refusal{Reason: mint.ReasonRestrictionNotEnforced, Dimension: "example.name"},
		},
		"a dimension that one method does not enforce": {
			[]registry.Dimension{enforcing("example.name", get)}, []values{granting("read", named("a"))}, []string{get, list},
			nil, mint.Refusal{Reason: mint.ReasonRestrictionNotEnforced, Position: 1, Dimension: "example.name"},
		},
		"one dimension of a rule not enforced": {
			[]registry.Dimension{enforcing("example.name", get)}, []values{granting("read", both)}, []string{get},
			nil, mint.Refusal{Reason: mint.ReasonRestrictionNotEnforced, Dimension: "example.kind"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			signer := &recorder{}
			made, caller := holding(t, signer, test.dimensions, test.grants...)

			minted, err := made.Mint(caller, mint.Request{Target: "records", Tenant: "tenant-a", Methods: test.methods})

			if test.refused.Reason != "" {
				refusal, refused := errors.AsType[*mint.Refusal](err)
				if !refused || *refusal != test.refused || len(signer.signed) != 0 {
					t.Fatalf("got %v, %d signed, want %v", err, len(signer.signed), &test.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := signer.signed[0].Only; !reflect.DeepEqual(got, test.only) {
				t.Errorf("only = %v, want %v", got, test.only)
			}
			var dimensions []string
			if test.only != nil {
				dimensions = []string{"example.name"}
			}
			if !slices.Equal(minted.Dimensions, dimensions) {
				t.Errorf("dimensions %v, want %v", minted.Dimensions, dimensions)
			}
		})
	}
}

func TestAVerifierHoldsARestrictedTokenToItsValues(t *testing.T) {
	signer, err := token.NewSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	only := values{"example.name": values{"prefix": []string{"a."}}}
	made, caller := holding(t, signer, []registry.Dimension{enforcing("example.name", get)}, granting("read", only))
	minted, err := made.Mint(caller, request())
	if err != nil {
		t.Fatal(err)
	}
	set := keySet(t, testKey().Public())
	verifier, err := token.NewVerifier(issuer, "records", token.Dimensions{"example.name": {get}}, keys{set}, clock)
	if err != nil {
		t.Fatal(err)
	}

	claims, err := verifier.Verify(t.Context(), token.Request{
		Authorization: []string{"Bearer " + minted.Token.Reveal()}, Method: get, Connection: tls.ConnectionState{},
	})

	if err != nil {
		t.Fatal(err)
	}
	if err := claims.Permit(map[string]string{"example.name": "a.b"}); err != nil {
		t.Errorf("a value it holds: %v", err)
	}
	if err := claims.Permit(map[string]string{"example.name": "b"}); err == nil {
		t.Error("a value it does not hold was passed")
	}
}
