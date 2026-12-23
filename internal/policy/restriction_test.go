package policy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/magntre/core/token"
)

func restricting(only any) object {
	file := configuration()
	grantOf(file, 0, 0)["only"] = only
	return file
}

func name(matcher string, values ...any) object {
	return object{"example.name": object{matcher: values}}
}

func TestAGrantHoldsItsValuesSortedAndOnce(t *testing.T) {
	file := restricting(object{
		"example.name": object{"equals": list{"b", "a", "b"}, "prefix": list{"d.", "c.", "d."}},
		"example.kind": object{"equals": list{"x"}},
	})
	found, targets := targetsOf(t, file, "reader")
	want := token.Rule{
		"example.name": {Equals: []string{"a", "b"}, Prefix: []string{"c.", "d."}},
		"example.kind": {Equals: []string{"x"}},
	}

	if got := targets[0].Grants[0].Only; !reflect.DeepEqual(got, want) {
		t.Errorf("only = %v, want %v", got, want)
	}
	if targets[0].Grants[1].Only != nil {
		t.Error("a grant without only has one")
	}
	targets[0].Grants[0].Only["example.name"].Equals[0] = "changed"
	delete(targets[0].Grants[0].Only, "example.kind")
	grants, _ := found.Grants("records", "tenant-a")
	if !reflect.DeepEqual(grants[0].Only, want) {
		t.Errorf("a change to the returned rule changed the policy: %v", grants[0].Only)
	}
}

func TestParseRefusesARestrictionItCannotHold(t *testing.T) {
	for label, only := range map[string]any{
		"null":                     nil,
		"a list":                   list{name("equals", "a")},
		"no dimension":             object{},
		"a name with a space":      object{"a b": object{"equals": list{"a"}}},
		"no matcher":               object{"example.name": object{}},
		"a null matcher":           object{"example.name": nil},
		"an unknown matcher":       name("suffix", "a"),
		"a matcher in other case":  name("Equals", "a"),
		"an empty list":            name("equals"),
		"an empty list beside one": object{"example.name": object{"equals": list{}, "prefix": list{"a"}}},
		"a null list beside one":   object{"example.name": object{"equals": nil, "prefix": list{"a"}}},
		"an empty value":           name("equals", "a", ""),
		"an empty prefix":          name("prefix", ""),
		"a null value":             name("equals", nil),
		"a number":                 name("equals", 1),
		"a value outside a list":   object{"example.name": object{"equals": "a"}},
	} {
		_, err := Parse(encode(t, restricting(only)))
		if err == nil || !strings.Contains(err.Error(), "callers[0].grants[0].only: must name dimensions") {
			t.Errorf("%s: %v", label, err)
		}
	}
}

func TestARestrictionFitsIn512Bytes(t *testing.T) {
	const around = len(`[{"example.name":{"equals":[""]}}]`)
	long := func(filler string, size int) object {
		return name("equals", strings.Repeat(filler, size-around))
	}
	two := func(first, second object, tenant string) object {
		file := configuration()
		caller(file, 0)["grants"] = list{
			object{"target": "records", "tenants": list{"tenant-a"}, "scopes": list{read}, "only": first},
			object{"target": "records", "tenants": list{tenant}, "scopes": list{write}, "only": second},
		}
		return file
	}

	for label, test := range map[string]struct {
		file object
		fits bool
	}{
		"512 bytes":                  {restricting(long("a", 512)), true},
		"513 bytes":                  {restricting(long("a", 513)), false},
		"two that add up":            {two(long("a", 300), long("b", 300), "tenant-a"), false},
		"two for separate tenants":   {two(long("a", 300), long("b", 300), "tenant-b"), true},
		"the same one twice":         {two(long("a", 400), long("a", 400), "tenant-a"), true},
		"escaped as a token carries": {restricting(name("equals", strings.Repeat(`"`, 300))), false},
	} {
		_, err := Parse(encode(t, test.file))
		switch {
		case test.fits && err != nil:
			t.Errorf("%s: %v", label, err)
		case !test.fits && (err == nil || !strings.Contains(err.Error(), "take at most 512 bytes")):
			t.Errorf("%s: %v", label, err)
		}
	}
}
