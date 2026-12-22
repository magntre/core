package token

import (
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
		set := keySet(t, now, key)
		if len(set.keys) != 0 || set.usable(now) {
			t.Errorf("%s: kept", name)
		}
	}
	set := keySet(t, now, changed("kty", "EC"), jwk(public), map[string]any{"use": "sig"})
	if len(set.keys) != 1 || set.keys[keyID(public)] == nil {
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
		"a key that is text":    `{"keys":["a"]}`,
		"duplicate member":      `{"keys":[],"keys":[]}`,
	}
	for name, document := range documents {
		if _, err := ParseKeySet([]byte(document), time.Unix(testNow, 0)); err == nil {
			t.Errorf("%s: accepted", name)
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
