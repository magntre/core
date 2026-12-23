package registry_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/magntre/core/internal/registry"
)

const (
	get    = "/example.v1.RecordService/Get"
	list   = "/example.v1.RecordService/List"
	put    = "/example.v1.RecordService/Put"
	remove = "/example.v1.RecordService/Delete"
)

func records() *registry.Registry {
	return registry.New([]registry.Target{
		{Name: "records", Registrar: "records-service", Scopes: []string{"read", "write", "delete", "purge"}, Marked: []string{"delete", "purge"}},
		{Name: "archive", Registrar: "archive-service", Scopes: []string{"read"}},
	})
}

func scope(name string, methods ...string) registry.Scope {
	return registry.Scope{Name: name, Methods: methods}
}

func register(t *testing.T, held *registry.Registry, scopes ...registry.Scope) registry.Registration {
	t.Helper()
	registration, err := held.Register("records-service", "records", scopes, nil)
	if err != nil {
		t.Fatal(err)
	}
	return registration
}

func check(t *testing.T, held *registry.Registry, scopes, methods []string, want registry.Answer, position int) {
	t.Helper()
	if answer, at, _ := held.Check("records", scopes, methods); answer != want || at != position {
		t.Errorf("Check(%v, %v) = %v, %d, want %v, %d", scopes, methods, answer, at, want, position)
	}
}

func TestOnlyTheNamedCallerRegistersATarget(t *testing.T) {
	held := records()
	for _, asked := range []struct{ caller, target string }{
		{"archive-service", "records"},
		{"records-service", "archive"},
		{"records-service", "vault"},
		{"", "records"},
	} {
		_, err := held.Register(asked.caller, asked.target, []registry.Scope{scope("read", get)}, nil)
		refusal, refused := errors.AsType[*registry.Refusal](err)
		if !refused || refusal.Reason != registry.ReasonNotRegistrar {
			t.Errorf("Register(%q, %q) = %v, want %s", asked.caller, asked.target, err, registry.ReasonNotRegistrar)
		}
	}
	check(t, held, []string{"read"}, []string{get}, registry.Unregistered, 0)
}

func dimension(name string, methods ...string) registry.Dimension {
	return registry.Dimension{Name: name, Methods: methods}
}

func TestARefusedDimensionChangesNothing(t *testing.T) {
	for name, refused := range map[string]struct {
		dimensions []registry.Dimension
		want       registry.Refusal
		message    string
	}{
		"a malformed name": {
			[]registry.Dimension{dimension("example.kind", put), dimension("two words")},
			registry.Refusal{Reason: registry.ReasonMalformedDimensionName, Position: 1},
			"MALFORMED_DIMENSION_NAME, dimensions[1]",
		},
		"named twice": {
			[]registry.Dimension{dimension("example.kind"), dimension("example.kind", put)},
			registry.Refusal{Reason: registry.ReasonDimensionNamedTwice, Dimension: "example.kind"},
			"DIMENSION_NAMED_TWICE, dimension example.kind",
		},
		"a malformed method path": {
			[]registry.Dimension{dimension("example.kind", put, "Get")},
			registry.Refusal{Reason: registry.ReasonMalformedMethod, Dimension: "example.kind", Position: 1},
			"MALFORMED_METHOD, dimension example.kind, methods[1]",
		},
	} {
		t.Run(name, func(t *testing.T) {
			held := records()
			scopes, dimensions := []registry.Scope{scope("read", get)}, []registry.Dimension{dimension("example.name", get)}
			if _, err := held.Register("records-service", "records", scopes, dimensions); err != nil {
				t.Fatal(err)
			}
			_, err := held.Register("records-service", "records", []registry.Scope{scope("read", put)}, refused.dimensions)
			refusal, found := errors.AsType[*registry.Refusal](err)
			if !found || *refusal != refused.want || err.Error() != refused.message {
				t.Fatalf("Register = %v, want %s", err, refused.message)
			}
			check(t, held, []string{"read"}, []string{get}, registry.Held, 0)
			again, err := held.Register("records-service", "records", scopes, dimensions)
			if err != nil || !reflect.DeepEqual(again, registry.Registration{}) {
				t.Errorf("what was registered before did not stay: %+v, %v", again, err)
			}
		})
	}
}

func TestARegistrationSaysWhichDimensionsChanged(t *testing.T) {
	held := records()
	declare := func(dimensions ...registry.Dimension) []registry.Change {
		t.Helper()
		registration, err := held.Register("records-service", "records", nil, dimensions)
		if err != nil {
			t.Fatal(err)
		}
		return registration.Dimensions
	}

	for _, step := range []struct {
		name string
		got  []registry.Change
		want []registry.Change
	}{
		{"declared", declare(dimension("example.name", put, get), dimension("example.kind", get)), []registry.Change{
			{Name: "example.kind", Added: []string{get}},
			{Name: "example.name", Added: []string{get, put}},
		}},
		{"the same again", declare(dimension("example.kind", get), dimension("example.name", get, put, get)), nil},
		{"one method moved, one dimension left out", declare(dimension("example.name", get, list)), []registry.Change{
			{Name: "example.kind", Removed: []string{get}},
			{Name: "example.name", Added: []string{list}, Removed: []string{put}},
		}},
	} {
		if !reflect.DeepEqual(step.got, step.want) {
			t.Errorf("%s: %+v, want %+v", step.name, step.got, step.want)
		}
	}
}

func TestADimensionGivesNoMethod(t *testing.T) {
	held := records()
	if _, err := held.Register("records-service", "records", nil, []registry.Dimension{dimension("example.name", get)}); err != nil {
		t.Fatal(err)
	}

	check(t, held, []string{"read"}, []string{get}, registry.NotHeld, 0)
	if methods := held.Methods("records", []string{"read"}); len(methods) != 0 {
		t.Errorf("Methods = %v, want none", methods)
	}
}

func TestScopesAndDimensionsAreSeenTogether(t *testing.T) {
	held := records()
	register := func(methods ...string) {
		scopes, dimensions := []registry.Scope{scope("read", methods...)}, []registry.Dimension{dimension("example.name", methods...)}
		if _, err := held.Register("records-service", "records", scopes, dimensions); err != nil {
			t.Error(err)
		}
	}
	register(get)
	var running sync.WaitGroup
	running.Go(func() {
		for i := range 200 {
			register([]string{get, put}[:1+i%2]...)
		}
	})
	running.Go(func() {
		for range 200 {
			answer, _, snapshot := held.Check("records", []string{"read"}, []string{get})
			if answer != registry.Held || snapshot.Holds("read", put) != snapshot.Enforces("example.name", put) {
				t.Errorf("Check saw two registrations at once: %v", answer)
			}
		}
	})
	running.Wait()
}

func TestARefusedRegistrationChangesNothing(t *testing.T) {
	for name, refused := range map[string]struct {
		scopes []registry.Scope
		want   registry.Refusal
	}{
		"a malformed scope name": {
			[]registry.Scope{scope("read", put), scope("two words")},
			registry.Refusal{Reason: registry.ReasonMalformedScopeName, Position: 1},
		},
		"a scope named twice": {
			[]registry.Scope{scope("read", put), scope("read", get)},
			registry.Refusal{Reason: registry.ReasonScopeNamedTwice, Scope: "read"},
		},
		"an ignored scope named twice": {
			[]registry.Scope{scope("other"), scope("other")},
			registry.Refusal{Reason: registry.ReasonScopeNamedTwice, Scope: "other"},
		},
		"a malformed method path": {
			[]registry.Scope{scope("read", put, "Get")},
			registry.Refusal{Reason: registry.ReasonMalformedMethod, Scope: "read", Position: 1},
		},
		"a malformed method path in an ignored scope": {
			[]registry.Scope{scope("other", "Get")},
			registry.Refusal{Reason: registry.ReasonMalformedMethod, Scope: "other"},
		},
		"a marked method also in a later scope": {
			[]registry.Scope{scope("delete", remove), scope("read", put, remove)},
			registry.Refusal{Reason: registry.ReasonMarkedMethodShared, Scope: "delete", Method: remove, Other: "read"},
		},
		"a marked method also in an earlier scope": {
			[]registry.Scope{scope("read", remove), scope("write", remove), scope("delete", remove)},
			registry.Refusal{Reason: registry.ReasonMarkedMethodShared, Scope: "delete", Method: remove, Other: "read"},
		},
		"a marked method also in an ignored scope": {
			[]registry.Scope{scope("delete", remove), scope("other", remove)},
			registry.Refusal{Reason: registry.ReasonMarkedMethodShared, Scope: "delete", Method: remove, Other: "other"},
		},
		"a method in two marked scopes": {
			[]registry.Scope{scope("delete", remove), scope("purge", remove)},
			registry.Refusal{Reason: registry.ReasonMarkedMethodShared, Scope: "delete", Method: remove, Other: "purge"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			held := records()
			register(t, held, scope("read", get))
			_, err := held.Register("records-service", "records", refused.scopes, nil)
			refusal, found := errors.AsType[*registry.Refusal](err)
			if !found || *refusal != refused.want {
				t.Fatalf("Register = %v, want %v", err, &refused.want)
			}
			if message := err.Error(); !strings.Contains(message, refused.want.Scope) || strings.Contains(message, "two words") {
				t.Errorf("%q does not name the scope, or repeats a malformed name", message)
			}
			if methods := held.Methods("records", []string{"read", "write", "delete", "purge"}); !slices.Equal(methods, []string{get}) {
				t.Errorf("the target holds %v, want %v", methods, []string{get})
			}
		})
	}
}

func TestUnmarkedScopesShareMethods(t *testing.T) {
	held := records()
	register(t, held, scope("read", get, get), scope("write", get, put))
	check(t, held, []string{"read"}, []string{get}, registry.Held, 0)
	check(t, held, []string{"write"}, []string{get}, registry.Held, 0)
}

func TestAMarkedScopeMayNameItsMethodTwice(t *testing.T) {
	held := records()
	register(t, held, scope("delete", remove, remove))
	check(t, held, []string{"delete"}, []string{remove}, registry.Held, 0)
}

func TestAScopeThatIsNotListedIsIgnoredAndNamed(t *testing.T) {
	held := records()
	registration := register(t, held, scope("later", put), scope("read", get), scope("after"))
	if want := []string{"later", "after"}; !slices.Equal(registration.Ignored, want) {
		t.Errorf("ignored %v, want %v", registration.Ignored, want)
	}
	check(t, held, []string{"later"}, []string{put}, registry.NotHeld, 0)
}

func TestARegistrationReplacesTheOneBefore(t *testing.T) {
	held := records()
	first := register(t, held, scope("write", put), scope("read", list, get))
	want := registry.Registration{First: true, Scopes: []registry.Change{
		{Name: "read", Added: []string{get, list}},
		{Name: "write", Added: []string{put}},
	}}
	if !reflect.DeepEqual(first, want) {
		t.Errorf("first registration = %+v, want %+v", first, want)
	}
	second := register(t, held, scope("read", get, put))
	want = registry.Registration{Scopes: []registry.Change{
		{Name: "read", Added: []string{put}, Removed: []string{list}},
		{Name: "write", Removed: []string{put}},
	}}
	if !reflect.DeepEqual(second, want) {
		t.Errorf("second registration = %+v, want %+v", second, want)
	}
	check(t, held, []string{"write"}, []string{put}, registry.NotHeld, 0)
	if same := register(t, held, scope("read", put, get)); !reflect.DeepEqual(same, registry.Registration{}) {
		t.Errorf("the same registration again = %+v, want nothing", same)
	}
}

func TestAMethodIsHeldWhenAGrantedScopeHasIt(t *testing.T) {
	held := records()
	register(t, held, scope("read", get, list), scope("write", put), scope("delete", remove))
	check(t, held, []string{"read", "write"}, []string{put, get}, registry.Held, 0)
	check(t, held, []string{"read", "write"}, []string{get, remove, put}, registry.NotHeld, 1)
	check(t, held, []string{"purge"}, []string{get}, registry.NotHeld, 0)
	check(t, held, []string{"read"}, nil, registry.NotHeld, 0)
	check(t, held, nil, []string{get}, registry.NotHeld, 0)
	if answer, _, _ := held.Check("archive", []string{"read"}, []string{get}); answer != registry.Unregistered {
		t.Errorf("another target answers %v, want %v", answer, registry.Unregistered)
	}
}

func TestOnlyAGrantedCallerLearnsThatATargetHasNotRegistered(t *testing.T) {
	held := records()
	check(t, held, []string{"read"}, []string{get}, registry.Unregistered, 0)
	check(t, held, nil, []string{get}, registry.NotHeld, 0)
	if answer, _, _ := held.Check("vault", []string{"read"}, []string{get}); answer != registry.NotHeld {
		t.Errorf("an unknown target answers %v, want %v", answer, registry.NotHeld)
	}
	register(t, held)
	check(t, held, []string{"read"}, []string{get}, registry.NotHeld, 0)
}

func TestMethodsAreThoseOfTheGrantedScopes(t *testing.T) {
	held := records()
	if methods := held.Methods("records", []string{"read"}); methods != nil {
		t.Errorf("before registration %v, want none", methods)
	}
	register(t, held, scope("read", list, get), scope("write", put, get), scope("delete", remove))
	if methods, want := held.Methods("records", []string{"write", "read"}), []string{get, list, put}; !slices.Equal(methods, want) {
		t.Errorf("Methods = %v, want %v", methods, want)
	}
	if methods := held.Methods("vault", []string{"read"}); methods != nil {
		t.Errorf("an unknown target has %v, want none", methods)
	}
}

func TestARegistrationIsSeenWhole(t *testing.T) {
	held := records()
	both := []string{"read", "write"}
	register(t, held, scope("read", get))
	var running sync.WaitGroup
	for _, registered := range []registry.Scope{scope("read", get), scope("write", put)} {
		running.Go(func() {
			for range 200 {
				if _, err := held.Register("records-service", "records", []registry.Scope{registered}, nil); err != nil {
					t.Error(err)
				}
			}
		})
	}
	running.Go(func() {
		for range 200 {
			if answer, _, _ := held.Check("records", both, []string{get, put}); answer != registry.NotHeld {
				t.Errorf("Check saw two registrations at once: %v", answer)
			}
			if methods := held.Methods("records", both); len(methods) != 1 {
				t.Errorf("Methods saw %v, want one registration", methods)
			}
		}
	})
	running.Wait()
}

func declared() registry.Target {
	return registry.Target{
		Name:                 "records",
		Registrar:            "records-service",
		RegistrarCredentials: []string{"first", "second"},
		Scopes:               []string{"read", "write"},
		Marked:               []string{"write"},
	}
}

func TestARegistrationStandsOnlyWhileWhatItRestsOnDoes(t *testing.T) {
	for name, row := range map[string]struct {
		change func(*registry.Target)
		stands bool
	}{
		"nothing changed":       {func(*registry.Target) {}, true},
		"scopes reordered":      {func(target *registry.Target) { slices.Reverse(target.Scopes) }, true},
		"a mark named twice":    {func(target *registry.Target) { target.Marked = append(target.Marked, "write") }, true},
		"a credential added":    {func(target *registry.Target) { target.RegistrarCredentials = []string{"first", "second", "third"} }, true},
		"a credential removed":  {func(target *registry.Target) { target.RegistrarCredentials = []string{"second"} }, false},
		"a credential replaced": {func(target *registry.Target) { target.RegistrarCredentials = []string{"first", "third"} }, false},
		"another registrar":     {func(target *registry.Target) { target.Registrar = "archive-service" }, false},
		"a scope added":         {func(target *registry.Target) { target.Scopes = append(target.Scopes, "later") }, false},
		"a scope removed":       {func(target *registry.Target) { target.Scopes = []string{"write"} }, false},
		"a mark added":          {func(target *registry.Target) { target.Marked = append(target.Marked, "read") }, false},
		"a mark removed":        {func(target *registry.Target) { target.Marked = nil }, false},
		"another target name":   {func(target *registry.Target) { target.Name = "archive" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			held := registry.New([]registry.Target{declared()})
			register(t, held, scope("read", get), scope("write", put))
			next := declared()
			row.change(&next)

			dropped := held.Declare([]registry.Target{next})

			methods, want := held.Methods("records", []string{"write"}), []string{put}
			var lost []string
			if !row.stands {
				want, lost = nil, []string{"records"}
			}
			if !slices.Equal(methods, want) || !slices.Equal(dropped, lost) {
				t.Errorf("the target holds %v and %v was dropped, want %v and %v", methods, dropped, want, lost)
			}
		})
	}
}

func TestANewDeclarationStartsEmptyAndRulesTheNextRegistration(t *testing.T) {
	held := registry.New(nil)
	check(t, held, []string{"read"}, []string{get}, registry.NotHeld, 0)
	if dropped := held.Declare([]registry.Target{declared()}); dropped != nil {
		t.Errorf("%v was dropped, want nothing", dropped)
	}
	check(t, held, []string{"read"}, []string{get}, registry.Unregistered, 0)
	register(t, held, scope("read", get))
	held.Declare(nil)
	held.Declare([]registry.Target{declared()})
	check(t, held, []string{"read"}, []string{get}, registry.Unregistered, 0)

	changed := declared()
	changed.Registrar, changed.Marked = "archive-service", []string{"read"}
	held.Declare([]registry.Target{changed})
	for caller, want := range map[string]registry.Reason{
		"records-service": registry.ReasonNotRegistrar,
		"archive-service": registry.ReasonMarkedMethodShared,
	} {
		_, err := held.Register(caller, "records", []registry.Scope{scope("read", get), scope("write", get)}, nil)
		if refusal, found := errors.AsType[*registry.Refusal](err); !found || refusal.Reason != want {
			t.Errorf("Register by %s = %v, want %s", caller, err, want)
		}
	}
}

func TestADeclarationLosesNoRegistration(t *testing.T) {
	targets := []registry.Target{declared()}
	held := registry.New(targets)
	for i := range 1000 {
		method := []string{get, put}[i%2]
		var running sync.WaitGroup
		running.Go(func() {
			held.Check("records", []string{"read"}, []string{method})
			held.Methods("records", []string{"read"})
		})
		running.Go(func() {
			if dropped := held.Declare(targets); dropped != nil {
				t.Errorf("the same declaration dropped %v", dropped)
			}
		})
		running.Go(func() {
			if _, err := held.Register("records-service", "records", []registry.Scope{scope("read", method)}, nil); err != nil {
				t.Error(err)
			}
		})
		running.Wait()
		if answer, _, _ := held.Check("records", []string{"read"}, []string{method}); answer != registry.Held {
			t.Fatalf("registration %d was lost: %v", i, answer)
		}
	}
}
