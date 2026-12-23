package token

import (
	"crypto/mldsa"
	"encoding/json/v2"
	"reflect"
	"testing"
	"time"
)

func TestParseKeySetIgnoresKeysItCannotUse(t *testing.T) {
	public := testKey().PublicKey()
	changed := func(name string, value any) map[string]any {
		key := jwk(public)
		key[name] = value
		return key
	}
	ignored := map[string]map[string]any{
		"another type":      changed("kty", "EC"),
		"another algorithm": changed("alg", "ML-DSA-65"),
		"no algorithm":      changed("alg", nil),
		"short key":         changed("pub", "AAAA"),
		"broken key":        changed("pub", "!"),
		"number key":        changed("pub", 1),
		"wrong kid":         changed("kid", "other"),
	}
	now := time.Unix(testNow, 0)
	for name, key := range ignored {
		document := jsonOf(t, map[string]any{"keys": []any{key}})
		if _, err := ParseKeySet([]byte(document), now); err == nil {
			t.Errorf("%s: kept", name)
		}
		if set := keySet(t, now, key, jwk(public)); len(set.keys) != 1 {
			t.Errorf("%s: %d keys beside a good one", name, len(set.keys))
		}
	}
	set := keySet(t, now, changed("kty", "EC"), jwk(public), map[string]any{"use": "sig"})
	if len(set.keys) != 1 || set.keys[KeyID(public)] == nil {
		t.Errorf("%d keys", len(set.keys))
	}
}

func TestKeySetAge(t *testing.T) {
	fetched := time.Unix(testNow, 0)
	set := keySet(t, fetched, jwk(testKey().PublicKey()))
	if !set.usable(fetched.Add(10 * time.Minute)) {
		t.Error("unusable after 10 minutes")
	}
	if set.usable(fetched.Add(10*time.Minute + time.Nanosecond)) {
		t.Error("usable after more than 10 minutes")
	}
}

func TestParseKeySetFails(t *testing.T) {
	private := jwk(testKey().PublicKey())
	private["priv"] = "AAAA"
	documents := map[string]string{
		"private key":           jsonOf(t, map[string]any{"keys": []any{private}}),
		"private key, any type": `{"keys":[{"kty":"EC","priv":null}]}`,
		"empty text":            "",
		"an array":              "[]",
		"no keys":               "{}",
		"null keys":             `{"keys":null}`,
		"an empty list":         `{"keys":[]}`,
		"a key that is text":    `{"keys":["a"]}`,
		"duplicate member":      `{"keys":[],"keys":[]}`,
	}
	for name, document := range documents {
		if _, err := ParseKeySet([]byte(document), time.Unix(testNow, 0)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEncodeKeySet(t *testing.T) {
	first := testKey().PublicKey()
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := EncodeKeySet(first, other.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	if want := jsonOf(t, map[string]any{"keys": []any{jwk(first), jwk(other.PublicKey())}}); !sameJSON(t, encoded, []byte(want)) {
		t.Errorf("encoded %s", encoded)
	}
	set, err := ParseKeySet(encoded, time.Unix(testNow, 0))
	if err != nil || len(set.keys) != 2 {
		t.Errorf("read back %v, %v", set, err)
	}
}

func sameJSON(t *testing.T, one, other []byte) bool {
	t.Helper()
	var decoded, expected any
	if err := json.Unmarshal(one, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(other, &expected); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(decoded, expected)
}

func TestEncodeKeySetRefuses(t *testing.T) {
	smaller, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string][]*mldsa.PublicKey{
		"no key":      nil,
		"a nil key":   {nil},
		"a small key": {testKey().PublicKey(), smaller.PublicKey()},
	} {
		if encoded, err := EncodeKeySet(keys...); err == nil {
			t.Errorf("%s: %s", name, encoded)
		}
	}
}

func FuzzParseKeySet(f *testing.F) {
	f.Add([]byte(jsonOf(f, map[string]any{"keys": []any{jwk(testKey().PublicKey())}})))
	f.Add([]byte(`{"keys":[{"kty":"AKP","alg":"ML-DSA-87","pub":"","kid":""}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		set, err := ParseKeySet(data, time.Unix(testNow, 0))
		if (err == nil) == (set == nil) {
			t.Errorf("set %v, error %v", set, err)
		}
	})
}
