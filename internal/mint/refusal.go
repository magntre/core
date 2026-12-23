package mint

import "fmt"

type Reason string

const (
	ReasonMalformedTarget     Reason = "MALFORMED_TARGET"
	ReasonMalformedTenant     Reason = "MALFORMED_TENANT"
	ReasonMalformedMethods    Reason = "MALFORMED_METHODS"
	ReasonMalformedMethod     Reason = "MALFORMED_METHOD"
	ReasonTargetNotGranted    Reason = "TARGET_NOT_GRANTED"
	ReasonTenantNotGranted    Reason = "TENANT_NOT_GRANTED"
	ReasonMethodNotGranted    Reason = "METHOD_NOT_GRANTED"
	ReasonTargetNotRegistered Reason = "TARGET_NOT_REGISTERED"
	ReasonTokenTooLarge       Reason = "TOKEN_TOO_LARGE"

	ReasonRestrictedDifferently  Reason = "RESTRICTED_DIFFERENTLY"
	ReasonRestrictionNotEnforced Reason = "RESTRICTION_NOT_ENFORCED"
)

type Refusal struct {
	Reason    Reason
	Position  int
	Dimension string
}

func (r *Refusal) Error() string {
	switch r.Reason {
	case ReasonMalformedMethod, ReasonMethodNotGranted, ReasonRestrictedDifferently:
		return fmt.Sprintf("%s, methods[%d]", r.Reason, r.Position)
	case ReasonRestrictionNotEnforced:
		return fmt.Sprintf("%s, methods[%d], dimension %s", r.Reason, r.Position, r.Dimension)
	default:
		return string(r.Reason)
	}
}

func refuse(reason Reason) *Refusal {
	return &Refusal{Reason: reason}
}
