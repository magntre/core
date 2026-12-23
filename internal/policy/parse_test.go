package policy

import (
	"encoding/json/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/syntax"
)

const (
	read   = "read"
	write  = "write"
	remove = "remove"
)

var (
	certificate = syntax.SHA384([]byte("certificate"))
	nextOne     = syntax.SHA384([]byte("next certificate"))
	secret      = syntax.SHA384([]byte("secret"))
)

type object = map[string]any

type list = []any

func configuration() object {
	return object{
		"issuer": "core.example",
		"targets": list{
			object{"name": "records", "address": "records.internal:8443", "registeredBy": "writer", "scopes": list{read, write, remove}},
			object{"name": "archive", "address": "[::1]:443", "registeredBy": "idle", "scopes": list{read, remove}},
		},
		"callers": list{
			object{"name": "reader", "certificates": list{certificate, nextOne}, "grants": list{
				object{"target": "records", "tenants": list{"tenant-a"}, "scopes": list{read}},
				object{"target": "records", "tenants": list{"tenant-b"}, "scopes": list{write}},
			}},
			object{"name": "writer", "secrets": list{secret}, "grants": list{
				object{"target": "records", "tenants": list{"tenant-a", "tenant-b"}, "scopes": list{write}},
			}},
			object{"name": "idle", "secrets": list{nextSecret()}},
		},
	}
}

func serving() object {
	return object{
		"listen": "0.0.0.0:8443", "certificate": "/core/server.pem", "key": "/core/server.key",
		"callerCAs": "/core/callers.pem", "signingKey": "/core/signing.key",
		"publishedKeys": list{"/core/next.pub"},
	}
}

func served(file object, member string, value any) {
	server := serving()
	server[member] = value
	file["server"] = server
}

func nextSecret() string {
	return syntax.SHA384([]byte("next secret"))
}

func target(file object, i int) object {
	return file["targets"].(list)[i].(object)
}

func caller(file object, i int) object {
	return file["callers"].(list)[i].(object)
}

func grantOf(file object, i, j int) object {
	return caller(file, i)["grants"].(list)[j].(object)
}

func separate(scopes, from list) list {
	return list{object{"scopes": scopes, "from": from}}
}

func encode(t *testing.T, file object) []byte {
	t.Helper()
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestGrantsSaysWhatACallerHolds(t *testing.T) {
	policy, err := Parse(encode(t, configuration()))
	if err != nil {
		t.Fatal(err)
	}
	grant := func(scope string, tenants ...string) []Grant {
		return []Grant{{Tenants: tenants, Scopes: []string{scope}}}
	}
	cases := []struct {
		name, caller, target, tenant string
		grants                       []Grant
		gap                          Gap
	}{
		{"one grant", "reader", "records", "tenant-a", grant(read, "tenant-a"), Granted},
		{"another grant of the same caller", "reader", "records", "tenant-b", grant(write, "tenant-b"), Granted},
		{"several tenants in a grant", "writer", "records", "tenant-b", grant(write, "tenant-a", "tenant-b"), Granted},
		{"another target", "reader", "archive", "tenant-a", nil, TargetNotGranted},
		{"a target nobody lists", "reader", "nowhere", "tenant-a", nil, TargetNotGranted},
		{"another tenant", "reader", "records", "tenant-c", nil, TenantNotGranted},
		{"no grant", "idle", "records", "tenant-a", nil, TargetNotGranted},
	}
	for _, test := range cases {
		found, ok := policy.Caller(test.caller)
		if !ok {
			t.Fatalf("%s: no caller %s", test.name, test.caller)
		}
		grants, gap := found.Grants(test.target, test.tenant)
		if !reflect.DeepEqual(grants, test.grants) || gap != test.gap {
			t.Errorf("%s: Grants = %v, %d, want %v, %d", test.name, grants, gap, test.grants, test.gap)
		}
	}
	if _, found := policy.Caller("nobody"); found {
		t.Error("found a caller that is not listed")
	}
	if targets, callers := policy.Size(); targets != 2 || callers != 3 {
		t.Errorf("Size = %d, %d, want 2, 3", targets, callers)
	}
	if got := policy.Issuer(); got != "core.example" {
		t.Errorf("Issuer = %q", got)
	}
	for name, want := range map[string]bool{"reader": true, "writer": false, "idle": false} {
		if found, _ := policy.Caller(name); found.UsesCertificate() != want {
			t.Errorf("%s: UsesCertificate = %v, want %v", name, !want, want)
		}
	}
}

func TestGrantsForOneTenantStayApart(t *testing.T) {
	file := configuration()
	grantOf(file, 0, 1)["tenants"] = list{"tenant-a"}
	found, _ := targetsOf(t, file, "reader")

	want := []Grant{
		{Tenants: []string{"tenant-a"}, Scopes: []string{read}},
		{Tenants: []string{"tenant-a"}, Scopes: []string{write}},
	}
	if grants, gap := found.Grants("records", "tenant-a"); gap != Granted || !reflect.DeepEqual(grants, want) {
		t.Errorf("Grants = %v, %d", grants, gap)
	}
}

func TestDeclarationsSayWhatTargetsMayRegister(t *testing.T) {
	file := configuration()
	target(file, 0)["certificateOnly"] = list{remove}
	target(file, 0)["separate"] = separate(list{remove}, list{write})
	target(file, 1)["registeredBy"] = "reader"
	policy, err := Parse(encode(t, file))
	if err != nil {
		t.Fatal(err)
	}
	want := []registry.Target{
		{Name: "records", Registrar: "writer", RegistrarCredentials: []string{secret},
			Scopes: []string{read, write, remove}, Marked: []string{remove, remove, write}},
		{Name: "archive", Registrar: "reader", RegistrarCredentials: []string{certificate, nextOne},
			Scopes: []string{read, remove}},
	}

	got := policy.Declarations()

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	got[0].Scopes[0], got[0].Marked[0], got[0].RegistrarCredentials[0], got[1] = "changed", "changed", "changed", registry.Target{}
	if again := policy.Declarations(); !reflect.DeepEqual(again, want) {
		t.Errorf("a change to the returned value changed the policy: %+v", again)
	}
}

func targetsOf(t *testing.T, file object, name string) (*Caller, []Target) {
	t.Helper()
	policy, err := Parse(encode(t, file))
	if err != nil {
		t.Fatal(err)
	}
	found, ok := policy.Caller(name)
	if !ok {
		t.Fatalf("no caller %s", name)
	}
	return found, found.Targets()
}

func TestTargetsAreWhatACallerIsGranted(t *testing.T) {
	spread := configuration()
	caller(spread, 0)["grants"] = list{
		object{"target": "archive", "tenants": list{"tenant-a"}, "scopes": list{read}},
		object{"target": "records", "tenants": list{"tenant-a"}, "scopes": list{write, write}},
		object{"target": "archive", "tenants": list{"tenant-b"}, "scopes": list{remove}},
	}
	grant := func(scope string, tenants ...string) Grant {
		return Grant{Tenants: tenants, Scopes: []string{scope}}
	}
	records := func(grants ...Grant) Target {
		return Target{Name: "records", Address: "records.internal:8443", Grants: grants}
	}

	for name, test := range map[string]struct {
		file   object
		caller string
		want   []Target
	}{
		"two grants for one target": {configuration(), "reader", []Target{records(grant(read, "tenant-a"), grant(write, "tenant-b"))}},
		"two tenants in one grant":  {configuration(), "writer", []Target{records(grant(write, "tenant-a", "tenant-b"))}},
		"no grant":                  {configuration(), "idle", nil},
		"targets in the order first named, repeats kept": {spread, "reader", []Target{
			{Name: "archive", Address: "[::1]:443", Grants: []Grant{grant(read, "tenant-a"), grant(remove, "tenant-b")}},
			records(Grant{Tenants: []string{"tenant-a"}, Scopes: []string{write, write}}),
		}},
	} {
		if _, got := targetsOf(t, test.file, test.caller); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestChangingWhatIsReturnedChangesNothing(t *testing.T) {
	found, got := targetsOf(t, configuration(), "reader")
	_, want := targetsOf(t, configuration(), "reader")
	grants, _ := found.Grants("records", "tenant-a")

	got[0].Grants[0].Tenants[0] = "tenant-c"
	got[0].Grants[0].Scopes[0] = remove
	got[0].Grants[1] = Grant{}
	got[0].Address = "elsewhere:1"
	grants[0].Scopes[0], grants[0].Tenants[0] = remove, "tenant-c"

	if after := found.Targets(); !reflect.DeepEqual(after, want) {
		t.Errorf("%+v", after)
	}
	wantGrants := []Grant{{Tenants: []string{"tenant-a"}, Scopes: []string{read}}}
	if after, _ := found.Grants("records", "tenant-a"); !reflect.DeepEqual(after, wantGrants) {
		t.Errorf("Grants = %v", after)
	}
}

func TestFindsACallerByItsCredential(t *testing.T) {
	policy, err := Parse(encode(t, configuration()))
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		find       func(string) (*Caller, bool)
		credential string
		want       string
	}{
		"a certificate":               {policy.CallerOfCertificate, certificate, "reader"},
		"another of the same caller":  {policy.CallerOfCertificate, nextOne, "reader"},
		"a secret":                    {policy.CallerOfSecret, secret, "writer"},
		"a secret as a certificate":   {policy.CallerOfCertificate, secret, ""},
		"a certificate as a secret":   {policy.CallerOfSecret, certificate, ""},
		"a certificate nobody listed": {policy.CallerOfCertificate, syntax.SHA384([]byte("other")), ""},
		"nothing":                     {policy.CallerOfSecret, "", ""},
	} {
		caller, found := test.find(test.credential)
		switch {
		case found != (test.want != ""):
			t.Errorf("%s: found = %v", name, found)
		case found && caller.Name() != test.want:
			t.Errorf("%s: found %s, want %s", name, caller.Name(), test.want)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	cases := map[string]struct {
		change func(object)
		want   string
	}{
		"no issuer":       {func(f object) { delete(f, "issuer") }, "issuer: must be"},
		"issuer too long": {func(f object) { f["issuer"] = strings.Repeat("a", 129) }, "issuer: must be"},
		"target name":     {func(f object) { target(f, 1)["name"] = "a b" }, "targets[1].name: must be"},
		"caller name":     {func(f object) { caller(f, 1)["name"] = "é" }, "callers[1].name: must be"},
		"tenant":          {func(f object) { grantOf(f, 0, 1)["tenants"] = list{"a\x7f"} }, "callers[0].grants[1].tenants[0]: must be"},
		"two targets":     {func(f object) { target(f, 1)["name"] = "records" }, "targets[1].name: another target"},
		"two callers":     {func(f object) { caller(f, 1)["name"] = "reader" }, "callers[1].name: another caller"},
		"no address":      {func(f object) { delete(target(f, 0), "address") }, "targets[0].address: must be"},
		"no port":         {func(f object) { target(f, 0)["address"] = "records.internal" }, "targets[0].address"},
		"no host":         {func(f object) { target(f, 0)["address"] = ":8443" }, "targets[0].address"},
		"port zero":       {func(f object) { target(f, 0)["address"] = "host:0" }, "targets[0].address"},
		"port too high":   {func(f object) { target(f, 0)["address"] = "host:65536" }, "targets[0].address"},
		"port by name":    {func(f object) { target(f, 0)["address"] = "host:https" }, "targets[0].address"},
		"space in host":   {func(f object) { target(f, 0)["address"] = "a b:443" }, "targets[0].address"},
		"path in host":    {func(f object) { target(f, 0)["address"] = "host/path:443" }, "targets[0].address"},
		"user in host":    {func(f object) { target(f, 0)["address"] = "user@host:443" }, "targets[0].address"},
		"no scopes":       {func(f object) { target(f, 1)["scopes"] = list{} }, "targets[1].scopes: must not be empty"},
		"scope name":      {func(f object) { target(f, 1)["scopes"] = list{read, "a b"} }, "targets[1].scopes[1]: must be"},
		"no registrar":    {func(f object) { delete(target(f, 0), "registeredBy") }, "targets[0].registeredBy: no caller"},
		"unknown registrar": {
			func(f object) { target(f, 1)["registeredBy"] = "nobody" },
			"targets[1].registeredBy: no caller",
		},
		"methods of a target": {func(f object) { target(f, 0)["methods"] = list{"/a.S/M"} }, "unknown member"},
		"methods of a grant":  {func(f object) { grantOf(f, 0, 0)["methods"] = list{"/a.S/M"} }, "unknown member"},
		"no credential":       {func(f object) { delete(caller(f, 2), "secrets") }, "callers[2]: must have"},
		"both kinds":          {func(f object) { caller(f, 0)["secrets"] = list{syntax.SHA384(nil)} }, "callers[0]: must have"},
		"short thumbprint":    {func(f object) { caller(f, 0)["certificates"] = list{certificate[1:]} }, "callers[0].certificates[0]: must be a SHA-384"},
		"padded digest":       {func(f object) { caller(f, 1)["secrets"] = list{secret[:63] + "="} }, "callers[1].secrets[0]: must be a SHA-384"},
		"listed twice by one caller": {
			func(f object) { caller(f, 0)["certificates"] = list{certificate, certificate} },
			"callers[0].certificates[1]: listed before",
		},
		"listed by two callers": {
			func(f object) { caller(f, 2)["secrets"] = list{secret} },
			"callers[2].secrets[0]: listed before",
		},
		"listed as both kinds": {
			func(f object) { caller(f, 1)["secrets"] = list{certificate} },
			"callers[1].secrets[0]: listed before",
		},
		"unknown target": {func(f object) { grantOf(f, 0, 0)["target"] = "other" }, "callers[0].grants[0].target: no target"},
		"unlisted scope": {
			func(f object) { grantOf(f, 0, 0)["scopes"] = list{read, "other"} },
			"callers[0].grants[0].scopes[1]: not a scope the target lists",
		},
		"no tenants":      {func(f object) { grantOf(f, 0, 0)["tenants"] = list{} }, "callers[0].grants[0].tenants: must not be empty"},
		"no grant scopes": {func(f object) { delete(grantOf(f, 0, 0), "scopes") }, "callers[0].grants[0].scopes: must not be empty"},
		"certificate only, held with a secret": {
			func(f object) { target(f, 0)["certificateOnly"] = list{write} },
			"callers[1].grants[0].scopes[0]: only a certificate caller",
		},
		"certificate only, not listed": {
			func(f object) { target(f, 0)["certificateOnly"] = list{"other"} },
			"targets[0].certificateOnly[0]: not a scope the target lists",
		},
		"held together across grants and tenants": {
			func(f object) { target(f, 0)["separate"] = separate(list{read}, list{remove, write}) },
			"callers[0].grants[0].scopes[0] and callers[0].grants[1].scopes[0]: no caller may hold both, by targets[0].separate[0]",
		},
		"held together in one grant": {
			func(f object) {
				target(f, 0)["separate"] = separate(list{read}, list{write})
				grantOf(f, 1, 0)["scopes"] = list{read, write}
			},
			"callers[1].grants[0].scopes[0] and callers[1].grants[0].scopes[1]: no caller may hold both",
		},
		"separation of an unlisted scope": {
			func(f object) { target(f, 1)["separate"] = separate(list{write}, list{read}) },
			"targets[1].separate[0].scopes[0]: not a scope the target lists",
		},
		"separation with one side": {
			func(f object) { target(f, 0)["separate"] = separate(list{read}, list{}) },
			"targets[0].separate[0].from: must not be empty",
		},
		"scope on both sides": {
			func(f object) { target(f, 0)["separate"] = separate(list{remove}, list{remove}) },
			"targets[0].separate[0]: a scope is in both lists",
		},
		"listen without a host":  {func(f object) { served(f, "listen", ":8443") }, "server.listen: must be"},
		"no server certificate":  {func(f object) { served(f, "certificate", "") }, "server.certificate: must be an absolute path"},
		"relative server key":    {func(f object) { served(f, "key", "server.key") }, "server.key: must be an absolute path"},
		"relative caller CAs":    {func(f object) { served(f, "callerCAs", "./callers.pem") }, "server.callerCAs: must be an absolute path"},
		"no signing key":         {func(f object) { served(f, "signingKey", nil) }, "server.signingKey: must be an absolute path"},
		"relative published key": {func(f object) { served(f, "publishedKeys", list{"/a", "b"}) }, "server.publishedKeys[1]: must be an absolute path"},
		"empty server":           {func(f object) { f["server"] = object{} }, "server.listen: must be"},
	}
	for name, test := range cases {
		file := configuration()
		test.change(file)
		policy, err := Parse(encode(t, file))
		switch {
		case err == nil || policy != nil:
			t.Errorf("%s: accepted", name)
		case !strings.Contains(err.Error(), test.want):
			t.Errorf("%s: error %q does not hold %q", name, err, test.want)
		}
	}
}

func TestParseKeepsTheServerMember(t *testing.T) {
	without, err := Parse(encode(t, configuration()))
	if err != nil {
		t.Fatal(err)
	}
	if server, found := without.Server(); found {
		t.Errorf("a server from a file without one: %+v", server)
	}

	file := configuration()
	file["server"] = serving()
	loaded, err := Parse(encode(t, file))
	if err != nil {
		t.Fatal(err)
	}
	server, found := loaded.Server()
	want := Server{
		Listen: "0.0.0.0:8443", Certificate: "/core/server.pem", Key: "/core/server.key",
		CallerCAs: "/core/callers.pem", SigningKey: "/core/signing.key", PublishedKeys: []string{"/core/next.pub"},
	}
	if !found || !reflect.DeepEqual(server, want) {
		t.Errorf("server %+v, %t", server, found)
	}
	server.PublishedKeys[0] = "changed"
	if again, _ := loaded.Server(); again.PublishedKeys[0] != "/core/next.pub" {
		t.Error("a change to the returned value changed the policy")
	}
}

func TestParseAcceptsMarksThatHold(t *testing.T) {
	file := configuration()
	target(file, 0)["certificateOnly"] = list{read}
	target(file, 0)["separate"] = separate(list{read}, list{remove})

	if _, err := Parse(encode(t, file)); err != nil {
		t.Fatal(err)
	}
}

func TestMarksCountWithinOneTarget(t *testing.T) {
	file := configuration()
	target(file, 0)["separate"] = separate(list{write}, list{remove})
	caller(file, 1)["grants"] = append(caller(file, 1)["grants"].(list),
		object{"target": "archive", "tenants": list{"tenant-c"}, "scopes": list{remove}})

	if _, err := Parse(encode(t, file)); err != nil {
		t.Fatal(err)
	}
}

func TestParseAcceptsTheEndsOfThePortRange(t *testing.T) {
	for _, address := range []string{"host:1", "host:65535"} {
		file := configuration()
		target(file, 0)["address"] = address

		if _, err := Parse(encode(t, file)); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestParseReportsEveryProblem(t *testing.T) {
	file := configuration()
	file["issuer"] = ""
	grantOf(file, 0, 0)["target"] = "other"

	_, err := Parse(encode(t, file))

	if err == nil || !strings.Contains(err.Error(), "issuer:") || !strings.Contains(err.Error(), "grants[0].target:") {
		t.Errorf("error = %v", err)
	}
}

func TestParseNamesTheLineOfADecodingProblem(t *testing.T) {
	cases := map[string]struct{ file, want string }{
		"not JSON":               {"{\n  \"issuer\": MARKER\n}", "line 2: not valid JSON"},
		"cut short":              {"{\n  \"issuer\": \"MARKER", "line 2: not valid JSON"},
		"empty":                  {"", "line 1: not valid JSON"},
		"two documents":          {"{}\n{\"MARKER\": 1}", "line 2: not valid JSON"},
		"unknown member":         {"{\n  \"issuer\": \"a\",\n  \"MARKER\": 1\n}", "line 3: unknown member"},
		"unknown nested member":  {"{\"callers\": [\n  {\n    \"MARKER\": []}]}", "line 3: unknown member"},
		"member in another case": {"{\n  \"Issuer\": \"MARKER\"}", "line 2: unknown member"},
		"repeated member":        {"{\n  \"issuer\": \"a\",\n  \"issuer\": \"MARKER\"}", "line 3: a member is repeated"},
		"wrong type":             {"{\n  \"issuer\": [\"MARKER\"]}", "line 2: a value has the wrong type"},
		"not an object":          {"\"MARKER\"", "line 1: a value has the wrong type"},
	}
	for name, test := range cases {
		_, err := Parse([]byte(test.file))
		switch {
		case err == nil:
			t.Errorf("%s: accepted", name)
		case err.Error() != test.want:
			t.Errorf("%s: error %q, want %q", name, err, test.want)
		}
	}
}

func TestParseNeverRepeatsAValue(t *testing.T) {
	const marker = "MARKER"
	spoiled := func(value string) string { return marker + " " + value }
	var spoil func(value any) any
	spoil = func(value any) any {
		switch value := value.(type) {
		case string:
			return spoiled(value)
		case list:
			changed := list{}
			for _, item := range value {
				changed = append(changed, spoil(item), spoil(item))
			}
			return changed
		case object:
			changed := object{}
			for name, member := range value {
				changed[name] = spoil(member)
			}
			return changed
		}
		return value
	}
	file := configuration()
	target(file, 0)["certificateOnly"] = list{write}
	target(file, 0)["separate"] = separate(list{read}, list{write})
	repeated := configuration()
	repeated["targets"] = list{target(repeated, 0), target(repeated, 0)}
	for _, i := range []int{0, 1} {
		target(repeated, i)["name"] = marker
		caller(repeated, i)["name"] = marker
		grantOf(repeated, i, 0)["target"] = marker
	}

	for name, changed := range map[string]any{"every value": spoil(file), "repeated names": repeated} {
		_, err := Parse(encode(t, changed.(object)))
		if err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}
