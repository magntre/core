package registry

import "fmt"

type Reason string

const (
	ReasonNotRegistrar       Reason = "NOT_REGISTRAR"
	ReasonMalformedScopeName Reason = "MALFORMED_SCOPE_NAME"
	ReasonScopeNamedTwice    Reason = "SCOPE_NAMED_TWICE"
	ReasonMalformedMethod    Reason = "MALFORMED_METHOD"
	ReasonMarkedMethodShared Reason = "MARKED_METHOD_SHARED"
)

type Refusal struct {
	Reason   Reason
	Position int
	Scope    string
	Method   string
	Other    string
}

func (r *Refusal) Error() string {
	switch r.Reason {
	case ReasonMalformedScopeName:
		return fmt.Sprintf("%s, scopes[%d]", r.Reason, r.Position)
	case ReasonScopeNamedTwice:
		return fmt.Sprintf("%s, scope %s", r.Reason, r.Scope)
	case ReasonMalformedMethod:
		return fmt.Sprintf("%s, scope %s, methods[%d]", r.Reason, r.Scope, r.Position)
	case ReasonMarkedMethodShared:
		return fmt.Sprintf("%s, %s of scope %s is also in scope %s", r.Reason, r.Method, r.Scope, r.Other)
	default:
		return string(r.Reason)
	}
}
