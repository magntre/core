package token

import "encoding/base64"

func encodedLength(size int) int {
	return base64.RawURLEncoding.EncodedLen(size)
}
