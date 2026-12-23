package token

import "github.com/magntre/core/internal/syntax"

type Reason string

const (
	ReasonKeySetUnavailable Reason = "KEY_SET_UNAVAILABLE"
	ReasonMissingToken      Reason = "MISSING_TOKEN"
	ReasonMalformed         Reason = "MALFORMED"
	ReasonUnknownKey        Reason = "UNKNOWN_KEY"
	ReasonBadSignature      Reason = "BAD_SIGNATURE"
	ReasonBadLifetime       Reason = "BAD_LIFETIME"
	ReasonExpired           Reason = "EXPIRED"
	ReasonNotYetValid       Reason = "NOT_YET_VALID"
	ReasonWrongIssuer       Reason = "WRONG_ISSUER"
	ReasonWrongAudience     Reason = "WRONG_AUDIENCE"
	ReasonBindingMismatch   Reason = "BINDING_MISMATCH"
	ReasonMethodNotListed   Reason = "METHOD_NOT_LISTED"

	ReasonRestrictionNotEnforced Reason = "RESTRICTION_NOT_ENFORCED"
	ReasonRestricted             Reason = "RESTRICTED"
)

type Refusal struct {
	Reason     Reason
	Subject    string
	ID         string
	IssuedAt   int64
	Expires    int64
	Dimensions []string
}

func (r *Refusal) Error() string {
	return string(r.Reason)
}

func refuse(reason Reason) *Refusal {
	return &Refusal{Reason: reason}
}

func refuseSigned(reason Reason, c Claims) *Refusal {
	refusal := refuse(reason)
	if syntax.IsIdentity(c.Subject) {
		refusal.Subject = c.Subject
	}
	if syntax.IsIdentity(c.ID) {
		refusal.ID = c.ID
	}
	switch reason {
	case ReasonBadLifetime, ReasonExpired, ReasonNotYetValid:
		refusal.IssuedAt, refusal.Expires = c.IssuedAt, c.Expires
	}
	return refusal
}
