package token

import "encoding/base64"

func encodeBase64(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func decodeBase64(value string) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || encodeBase64(decoded) != value {
		return nil, false
	}
	return decoded, true
}

func encodedLength(size int) int {
	return base64.RawURLEncoding.EncodedLen(size)
}
