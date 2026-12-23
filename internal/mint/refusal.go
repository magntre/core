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
)

type Refusal struct {
	Reason   Reason
	Position int
}

func (r *Refusal) Error() string {
	if r.Reason == ReasonMalformedMethod || r.Reason == ReasonMethodNotGranted {
		return fmt.Sprintf("%s, methods[%d]", r.Reason, r.Position)
	}
	return string(r.Reason)
}

func refuse(reason Reason) *Refusal {
	return &Refusal{Reason: reason}
}
