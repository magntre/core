package policy

import (
	"encoding/json/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/magntre/core/internal/syntax"
)

const (
	get    = "/example.v1.RecordService/Get"
	put    = "/example.v1.RecordService/Put"
	remove = "/example.v1.RecordService/Remove"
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
			object{"name": "records", "address": "records.internal:8443", "methods": list{get, put, remove}},
			object{"name": "archive", "address": "[::1]:443", "methods": list{get, remove}},
		},
		"callers": list{
			object{"name": "reader", "certificates": list{certificate, nextOne}, "grants": list{
				object{"target": "records", "tenants": list{"tenant-a"}, "methods": list{get}},
				object{"target": "records", "tenants": list{"tenant-b"}, "methods": list{put}},
			}},
			object{"name": "writer", "secrets": list{secret}, "grants": list{
				object{"target": "records", "tenants": list{"tenant-a", "tenant-b"}, "methods": list{put}},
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

func separate(methods, from list) list {
	return list{object{"methods": methods, "from": from}}
}

func encode(t *testing.T, file object) []byte {
	t.Helper()
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCheckSaysWhatIsNotGranted(t *testing.T) {
	policy, err := Parse(encode(t, configuration()))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, caller, target, tenant string
		methods                      []string
		gap                          Gap
		position                     int
	}{
		{"one grant", "reader", "records", "tenant-a", []string{get}, Granted, 0},
		{"another grant of the same caller", "reader", "records", "tenant-b", []string{put}, Granted, 0},
		{"several tenants in a grant", "writer", "records", "tenant-b", []string{put}, Granted, 0},
		{"repeated method", "reader", "records", "tenant-a", []string{get, get}, Granted, 0},
		{"another target", "reader", "archive", "tenant-a", []string{get}, TargetNotGranted, 0},
		{"a target nobody lists", "reader", "nowhere", "tenant-a", []string{get}, TargetNotGranted, 0},
		{"another tenant", "reader", "records", "tenant-c", []string{get}, TenantNotGranted, 0},
		{"a method of another tenant", "reader", "records", "tenant-b", []string{get}, MethodNotGranted, 0},
		{"another method", "reader", "records", "tenant-a", []string{put}, MethodNotGranted, 0},
		{"one method too many", "reader", "records", "tenant-a", []string{get, put}, MethodNotGranted, 1},
		{"the middle one of three", "reader", "records", "tenant-a", []string{get, remove, get}, MethodNotGranted, 1},
		{"the first of two", "reader", "records", "tenant-a", []string{put, remove}, MethodNotGranted, 0},
		{"another caller's grant", "writer", "records", "tenant-a", []string{get}, MethodNotGranted, 0},
		{"no grant", "idle", "records", "tenant-a", []string{get}, TargetNotGranted, 0},
		{"no method", "reader", "records", "tenant-a", nil, MethodNotGranted, 0},
	}
	for _, test := range cases {
		found, ok := policy.Caller(test.caller)
		if !ok {
			t.Fatalf("%s: no caller %s", test.name, test.caller)
		}
		gap, position := found.Check(test.target, test.tenant, test.methods)
		if gap != test.gap || position != test.position {
			t.Errorf("%s: Check = %d, %d, want %d, %d", test.name, gap, position, test.gap, test.position)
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
		object{"target": "archive", "tenants": list{"tenant-a"}, "methods": list{get}},
		object{"target": "records", "tenants": list{"tenant-a"}, "methods": list{put, put}},
		object{"target": "archive", "tenants": list{"tenant-b"}, "methods": list{remove}},
	}
	grant := func(method string, tenants ...string) Grant {
		return Grant{Tenants: tenants, Methods: []string{method}}
	}
	records := func(grants ...Grant) Target {
		return Target{Name: "records", Address: "records.internal:8443", Grants: grants}
	}

	for name, test := range map[string]struct {
		file   object
		caller string
		want   []Target
	}{
		"two grants for one target": {configuration(), "reader", []Target{records(grant(get, "tenant-a"), grant(put, "tenant-b"))}},
		"two tenants in one grant":  {configuration(), "writer", []Target{records(grant(put, "tenant-a", "tenant-b"))}},
		"no grant":                  {configuration(), "idle", nil},
		"targets in the order first named, repeats kept": {spread, "reader", []Target{
			{Name: "archive", Address: "[::1]:443", Grants: []Grant{grant(get, "tenant-a"), grant(remove, "tenant-b")}},
			records(Grant{Tenants: []string{"tenant-a"}, Methods: []string{put, put}}),
		}},
	} {
		if _, got := targetsOf(t, test.file, test.caller); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestChangingWhatTargetsReturnsChangesNothing(t *testing.T) {
	found, got := targetsOf(t, configuration(), "reader")
	_, want := targetsOf(t, configuration(), "reader")

	got[0].Grants[0].Tenants[0] = "tenant-c"
	got[0].Grants[0].Methods[0] = remove
	got[0].Grants[1] = Grant{}
	got[0].Address = "elsewhere:1"

	if after := found.Targets(); !reflect.DeepEqual(after, want) {
		t.Errorf("%+v", after)
	}
	if gap, _ := found.Check("records", "tenant-a", []string{get}); gap != Granted {
		t.Errorf("Check = %d", gap)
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
		"no issuer":        {func(f object) { delete(f, "issuer") }, "issuer: must be"},
		"issuer too long":  {func(f object) { f["issuer"] = strings.Repeat("a", 129) }, "issuer: must be"},
		"target name":      {func(f object) { target(f, 1)["name"] = "a b" }, "targets[1].name: must be"},
		"caller name":      {func(f object) { caller(f, 1)["name"] = "é" }, "callers[1].name: must be"},
		"tenant":           {func(f object) { grantOf(f, 0, 1)["tenants"] = list{"a\x7f"} }, "callers[0].grants[1].tenants[0]: must be"},
		"two targets":      {func(f object) { target(f, 1)["name"] = "records" }, "targets[1].name: another target"},
		"two callers":      {func(f object) { caller(f, 1)["name"] = "reader" }, "callers[1].name: another caller"},
		"no address":       {func(f object) { delete(target(f, 0), "address") }, "targets[0].address: must be"},
		"no port":          {func(f object) { target(f, 0)["address"] = "records.internal" }, "targets[0].address"},
		"no host":          {func(f object) { target(f, 0)["address"] = ":8443" }, "targets[0].address"},
		"port zero":        {func(f object) { target(f, 0)["address"] = "host:0" }, "targets[0].address"},
		"port too high":    {func(f object) { target(f, 0)["address"] = "host:65536" }, "targets[0].address"},
		"port by name":     {func(f object) { target(f, 0)["address"] = "host:https" }, "targets[0].address"},
		"space in host":    {func(f object) { target(f, 0)["address"] = "a b:443" }, "targets[0].address"},
		"path in host":     {func(f object) { target(f, 0)["address"] = "host/path:443" }, "targets[0].address"},
		"user in host":     {func(f object) { target(f, 0)["address"] = "user@host:443" }, "targets[0].address"},
		"no methods":       {func(f object) { target(f, 1)["methods"] = list{} }, "targets[1].methods: must not be empty"},
		"not a path":       {func(f object) { target(f, 1)["methods"] = list{get, "Put"} }, "targets[1].methods[1]: must be"},
		"no credential":    {func(f object) { delete(caller(f, 2), "secrets") }, "callers[2]: must have"},
		"both kinds":       {func(f object) { caller(f, 0)["secrets"] = list{syntax.SHA384(nil)} }, "callers[0]: must have"},
		"short thumbprint": {func(f object) { caller(f, 0)["certificates"] = list{certificate[1:]} }, "callers[0].certificates[0]: must be a SHA-384"},
		"padded digest":    {func(f object) { caller(f, 1)["secrets"] = list{secret[:63] + "="} }, "callers[1].secrets[0]: must be a SHA-384"},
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
		"unlisted method": {
			func(f object) { grantOf(f, 0, 0)["methods"] = list{get, "/a.S/M"} },
			"callers[0].grants[0].methods[1]: not a method the target lists",
		},
		"no tenants":       {func(f object) { grantOf(f, 0, 0)["tenants"] = list{} }, "callers[0].grants[0].tenants: must not be empty"},
		"no grant methods": {func(f object) { delete(grantOf(f, 0, 0), "methods") }, "callers[0].grants[0].methods: must not be empty"},
		"certificate only, held with a secret": {
			func(f object) { target(f, 0)["certificateOnly"] = list{put} },
			"callers[1].grants[0].methods[0]: only a certificate caller",
		},
		"certificate only, not listed": {
			func(f object) { target(f, 0)["certificateOnly"] = list{"/a.S/M"} },
			"targets[0].certificateOnly[0]: not a method the target lists",
		},
		"held together across grants and tenants": {
			func(f object) { target(f, 0)["separate"] = separate(list{get}, list{remove, put}) },
			"callers[0].grants[0].methods[0] and callers[0].grants[1].methods[0]: no caller may hold both, by targets[0].separate[0]",
		},
		"held together in one grant": {
			func(f object) {
				target(f, 0)["separate"] = separate(list{get}, list{put})
				grantOf(f, 1, 0)["methods"] = list{get, put}
			},
			"callers[1].grants[0].methods[0] and callers[1].grants[0].methods[1]: no caller may hold both",
		},
		"held together across targets": {
			func(f object) {
				target(f, 1)["separate"] = separate(list{put}, list{remove})
				grantOf(f, 1, 0)["target"] = "records"
				caller(f, 1)["grants"] = append(caller(f, 1)["grants"].(list),
					object{"target": "archive", "tenants": list{"tenant-c"}, "methods": list{remove}})
				target(f, 1)["methods"] = list{put, remove}
			},
			"callers[1].grants[0].methods[0] and callers[1].grants[1].methods[0]: no caller may hold both, by targets[1].separate[0]",
		},
		"separation of an unlisted method": {
			func(f object) { target(f, 1)["separate"] = separate(list{put}, list{get}) },
			"targets[1].separate[0].methods[0]: not a method the target lists",
		},
		"separation with one side": {
			func(f object) { target(f, 0)["separate"] = separate(list{get}, list{}) },
			"targets[0].separate[0].from: must not be empty",
		},
		"method on both sides": {
			func(f object) { target(f, 0)["separate"] = separate(list{remove}, list{remove}) },
			"targets[0].separate[0]: a method is in both lists",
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
	target(file, 0)["certificateOnly"] = list{get}
	target(file, 0)["separate"] = separate(list{get}, list{remove})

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
	target(file, 0)["certificateOnly"] = list{put}
	target(file, 0)["separate"] = separate(list{get}, list{put})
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
