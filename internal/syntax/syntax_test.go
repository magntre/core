package syntax

import (
	"strings"
	"testing"
)

func TestIsIdentity(t *testing.T) {
	for value, want := range map[string]bool{
		"!":                      true,
		strings.Repeat("~", 128): true,
		"":                       false,
		strings.Repeat("a", 129): false,
		"a b":                    false,
		"a\x7f":                  false,
		"a\n":                    false,
		"é":                      false,
	} {
		if got := IsIdentity(value); got != want {
			t.Errorf("IsIdentity(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestIsMethodPath(t *testing.T) {
	for value, want := range map[string]bool{
		"/Service/Method":          true,
		"/_a.b_2.S_/_m1":           true,
		"":                         false,
		"a.S/M":                    false,
		"/a.S":                     false,
		"/a..S/M":                  false,
		"/a.S/1M":                  false,
		"/a.S/M/N":                 false,
		"/a.S/M\n":                 false,
		"/a-b.S/M":                 false,
		"/example.v1.Service/*":    false,
		"/example.v1.Service/Méth": false,
	} {
		if got := IsMethodPath(value); got != want {
			t.Errorf("IsMethodPath(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestIsSHA384(t *testing.T) {
	digest := SHA384(nil)
	for value, want := range map[string]bool{
		digest:                         true,
		strings.Repeat("_", 64):        true,
		"":                             false,
		digest[1:]:                     false,
		digest + "A":                   false,
		EncodeBase64(make([]byte, 47)): false,
		EncodeBase64(make([]byte, 49)): false,
		digest[:63] + "=":              false,
		digest[:63] + "+":              false,
		digest[:63] + "/":              false,
		digest[:63] + "\n":             false,
	} {
		if got := IsSHA384(value); got != want {
			t.Errorf("IsSHA384(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestSHA384IsOfTheBytesGiven(t *testing.T) {
	const want = "OLBgp1GsljhM2TJ-sbHjaiH9txEUvgdDTAzHv2P24donTt6_529l-9Ua0vFImLlb"

	if got := SHA384(nil); got != want {
		t.Errorf("SHA384(nil) = %s, want %s", got, want)
	}
}
