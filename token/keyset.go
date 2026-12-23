package token

import (
	"crypto/mldsa"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/magntre/core/internal/syntax"
)

const maxKeySetAge = 10 * time.Minute

type KeySet struct {
	keys    map[string]*mldsa.PublicKey
	fetched time.Time
}

func ParseKeySet(data []byte, fetched time.Time) (*KeySet, error) {
	var document struct {
		Keys []map[string]jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &document); err != nil || document.Keys == nil {
		return nil, errors.New("token: not a JSON Web Key Set")
	}
	set := &KeySet{keys: map[string]*mldsa.PublicKey{}, fetched: fetched}
	for _, members := range document.Keys {
		if _, private := members["priv"]; private {
			return nil, errors.New("token: the key set holds a private key")
		}
		if id, public, ok := publicKey(members); ok {
			set.keys[id] = public
		}
	}
	if len(set.keys) == 0 {
		return nil, errors.New("token: the key set holds no key that can be used")
	}
	return set, nil
}

type webKey struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"kty"`
	Public    string `json:"pub"`
}

func EncodeKeySet(keys ...*mldsa.PublicKey) ([]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("token: a key set needs a key")
	}
	var document struct {
		Keys []webKey `json:"keys"`
	}
	for _, key := range keys {
		if key == nil || key.Parameters() != mldsa.MLDSA87() {
			return nil, errors.New("token: a published key is not " + algorithm)
		}
		document.Keys = append(document.Keys, webKey{algorithm, KeyID(key), keyType, syntax.EncodeBase64(key.Bytes())})
	}
	return json.Marshal(document)
}

func publicKey(members map[string]jsontext.Value) (string, *mldsa.PublicKey, bool) {
	if text(members["kty"]) != keyType || text(members["alg"]) != algorithm {
		return "", nil, false
	}
	encoded, ok := syntax.DecodeBase64(text(members["pub"]))
	if !ok {
		return "", nil, false
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA87(), encoded)
	if err != nil {
		return "", nil, false
	}
	id := KeyID(public)
	return id, public, text(members["kid"]) == id
}

func text(value jsontext.Value) string {
	var decoded string
	if value.Kind() != jsontext.KindString || json.Unmarshal(value, &decoded) != nil {
		return ""
	}
	return decoded
}

func (s *KeySet) usable(now time.Time) bool {
	return s != nil && len(s.keys) > 0 && now.Sub(s.fetched) <= maxKeySetAge
}
