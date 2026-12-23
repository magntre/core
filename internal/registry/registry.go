package registry

import (
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/magntre/core/internal/syntax"
)

type Target struct {
	Name                 string
	Registrar            string
	RegistrarCredentials []string
	Scopes               []string
	Marked               []string
}

type Scope struct {
	Name    string
	Methods []string
}

type Dimension struct {
	Name    string
	Methods []string
}

type Change struct {
	Name    string
	Added   []string
	Removed []string
}

type Registration struct {
	First      bool
	Scopes     []Change
	Dimensions []Change
	Ignored    []string
}

type Answer int

const (
	NotHeld Answer = iota
	Held
	Unregistered
)

type methodSets map[string]map[string]bool

type Snapshot struct {
	scopes     methodSets
	dimensions methodSets
}

func (s Snapshot) Holds(scope, method string) bool {
	return s.scopes[scope][method]
}

func (s Snapshot) Enforces(dimension, method string) bool {
	return s.dimensions[dimension][method]
}

type slot struct {
	registrar   string
	credentials map[string]bool
	listed      map[string]bool
	marked      map[string]bool
	current     atomic.Pointer[Snapshot]
}

type table map[string]*slot

type Registry struct {
	writing sync.Mutex
	targets atomic.Pointer[table]
}

func New(targets []Target) *Registry {
	registry := &Registry{}
	registry.targets.Store(&table{})
	registry.Declare(targets)
	return registry
}

func (r *Registry) Declare(targets []Target) (dropped []string) {
	r.writing.Lock()
	defer r.writing.Unlock()
	next := table{}
	for _, target := range targets {
		next[target.Name] = &slot{
			registrar:   target.Registrar,
			credentials: set(target.RegistrarCredentials),
			listed:      set(target.Scopes),
			marked:      set(target.Marked),
		}
	}
	for name, before := range *r.targets.Load() {
		registered := before.current.Load()
		if registered == nil {
			continue
		}
		if after, found := next[name]; found && before.standsIn(after) {
			after.current.Store(registered)
		} else {
			dropped = append(dropped, name)
		}
	}
	r.targets.Store(&next)
	slices.Sort(dropped)
	return dropped
}

func (s *slot) standsIn(next *slot) bool {
	for credential := range s.credentials {
		if !next.credentials[credential] {
			return false
		}
	}
	return s.registrar == next.registrar && maps.Equal(s.listed, next.listed) && maps.Equal(s.marked, next.marked)
}

func set(values []string) map[string]bool {
	members := map[string]bool{}
	for _, value := range values {
		members[value] = true
	}
	return members
}

func (r *Registry) Register(caller, target string, scopes []Scope, dimensions []Dimension) (Registration, error) {
	r.writing.Lock()
	defer r.writing.Unlock()
	slot, found := (*r.targets.Load())[target]
	if !found || slot.registrar != caller {
		return Registration{}, &Refusal{Reason: ReasonNotRegistrar}
	}
	held, ignored, err := slot.read(scopes)
	if err != nil {
		return Registration{}, err
	}
	enforced, err := readDimensions(dimensions)
	if err != nil {
		return Registration{}, err
	}
	registration := Registration{Ignored: ignored}
	var previous Snapshot
	if replaced := slot.current.Swap(&Snapshot{scopes: held, dimensions: enforced}); replaced != nil {
		previous = *replaced
	} else {
		registration.First = true
	}
	registration.Scopes = changes(previous.scopes, held)
	registration.Dimensions = changes(previous.dimensions, enforced)
	return registration, nil
}

func (s *slot) read(scopes []Scope) (methodSets, []string, error) {
	listed := methodSets{}
	var ignored []string
	named := map[string]bool{}
	owners := map[string]string{}
	for i, scope := range scopes {
		if !syntax.IsIdentity(scope.Name) {
			return nil, nil, &Refusal{Reason: ReasonMalformedScopeName, Position: i}
		}
		if named[scope.Name] {
			return nil, nil, &Refusal{Reason: ReasonScopeNamedTwice, Scope: scope.Name}
		}
		named[scope.Name] = true
		for j, method := range scope.Methods {
			if !syntax.IsMethodPath(method) {
				return nil, nil, &Refusal{Reason: ReasonMalformedMethod, Scope: scope.Name, Position: j}
			}
			owner, owned := owners[method]
			switch {
			case !owned:
				owners[method] = scope.Name
			case owner == scope.Name:
			case s.marked[owner]:
				return nil, nil, &Refusal{Reason: ReasonMarkedMethodShared, Scope: owner, Method: method, Other: scope.Name}
			case s.marked[scope.Name]:
				return nil, nil, &Refusal{Reason: ReasonMarkedMethodShared, Scope: scope.Name, Method: method, Other: owner}
			}
		}
		if s.listed[scope.Name] {
			listed[scope.Name] = set(scope.Methods)
		} else {
			ignored = append(ignored, scope.Name)
		}
	}
	return listed, ignored, nil
}

func readDimensions(dimensions []Dimension) (methodSets, error) {
	enforced := methodSets{}
	for i, dimension := range dimensions {
		if !syntax.IsIdentity(dimension.Name) {
			return nil, &Refusal{Reason: ReasonMalformedDimensionName, Position: i}
		}
		if _, named := enforced[dimension.Name]; named {
			return nil, &Refusal{Reason: ReasonDimensionNamedTwice, Dimension: dimension.Name}
		}
		for j, method := range dimension.Methods {
			if !syntax.IsMethodPath(method) {
				return nil, &Refusal{Reason: ReasonMalformedMethod, Dimension: dimension.Name, Position: j}
			}
		}
		enforced[dimension.Name] = set(dimension.Methods)
	}
	return enforced, nil
}

func changes(previous, next methodSets) []Change {
	names := slices.AppendSeq(slices.Collect(maps.Keys(previous)), maps.Keys(next))
	slices.Sort(names)
	var changed []Change
	for _, name := range slices.Compact(names) {
		change := Change{Name: name, Added: without(next[name], previous[name]), Removed: without(previous[name], next[name])}
		if len(change.Added) > 0 || len(change.Removed) > 0 {
			changed = append(changed, change)
		}
	}
	return changed
}

func without(methods, others map[string]bool) []string {
	var rest []string
	for method := range methods {
		if !others[method] {
			rest = append(rest, method)
		}
	}
	slices.Sort(rest)
	return rest
}

func (r *Registry) Check(target string, scopes, methods []string) (Answer, int, Snapshot) {
	slot, found := (*r.targets.Load())[target]
	if !found || len(scopes) == 0 || len(methods) == 0 {
		return NotHeld, 0, Snapshot{}
	}
	current := slot.current.Load()
	if current == nil {
		return Unregistered, 0, Snapshot{}
	}
	for i, method := range methods {
		if !slices.ContainsFunc(scopes, func(scope string) bool { return current.Holds(scope, method) }) {
			return NotHeld, i, Snapshot{}
		}
	}
	return Held, 0, *current
}

func (r *Registry) Methods(target string, scopes []string) []string {
	slot, found := (*r.targets.Load())[target]
	if !found {
		return nil
	}
	current := slot.current.Load()
	if current == nil {
		return nil
	}
	held := map[string]bool{}
	for _, scope := range scopes {
		maps.Copy(held, current.scopes[scope])
	}
	return slices.Sorted(maps.Keys(held))
}
