package token

const redacted = "[redacted]"

type Token struct {
	compact *string
}

func (t Token) Reveal() string {
	if t.compact == nil {
		return ""
	}
	return *t.compact
}

func (Token) String() string {
	return redacted
}
