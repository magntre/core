package syntax

import (
	"crypto/sha512"
	"encoding/base64"
	"regexp"
)

const (
	MaxIdentityBytes  = 128
	firstIdentityByte = 0x21
	lastIdentityByte  = 0x7E
	digestChars       = sha512.Size384 * 4 / 3
)

var methodPath = regexp.MustCompile(`^/([A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*/[A-Za-z_][A-Za-z0-9_]*$`)

func IsIdentity(value string) bool {
	if len(value) == 0 || len(value) > MaxIdentityBytes {
		return false
	}
	for i := range len(value) {
		if value[i] < firstIdentityByte || value[i] > lastIdentityByte {
			return false
		}
	}
	return true
}

func IsMethodPath(value string) bool {
	return methodPath.MatchString(value)
}

func IsSHA384(value string) bool {
	if len(value) != digestChars {
		return false
	}
	digest, ok := DecodeBase64(value)
	return ok && len(digest) == sha512.Size384
}

func SHA384(data []byte) string {
	digest := sha512.Sum384(data)
	return EncodeBase64(digest[:])
}

func EncodeBase64(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func DecodeBase64(value string) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || EncodeBase64(decoded) != value {
		return nil, false
	}
	return decoded, true
}
