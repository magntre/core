package authn

import (
	"fmt"
	"time"
)

type Reason string

const (
	ReasonNoHandshake            Reason = "NO_HANDSHAKE"
	ReasonNoCredential           Reason = "NO_CREDENTIAL"
	ReasonBothCredentials        Reason = "BOTH_CREDENTIALS"
	ReasonMalformedAuthorization Reason = "MALFORMED_AUTHORIZATION"
	ReasonUnknownSecret          Reason = "UNKNOWN_SECRET"
	ReasonUnverifiedCertificate  Reason = "UNVERIFIED_CERTIFICATE"
	ReasonCertificateNotYetValid Reason = "CERTIFICATE_NOT_YET_VALID"
	ReasonCertificateExpired     Reason = "CERTIFICATE_EXPIRED"
	ReasonCertificateRules       Reason = "CERTIFICATE_RULES"
	ReasonUnknownCertificate     Reason = "UNKNOWN_CERTIFICATE"
)

type Refusal struct {
	Reason     Reason
	Thumbprint string
	Position   int
	Date       time.Time
	Rule       error
}

func (r *Refusal) Error() string {
	text := string(r.Reason)
	if r.Thumbprint != "" {
		text += ", caller certificate " + r.Thumbprint
	}
	if !r.Date.IsZero() || r.Rule != nil {
		text += fmt.Sprintf(", chain[%d]", r.Position)
	}
	if !r.Date.IsZero() {
		text += ", " + r.Date.UTC().Format(time.RFC3339)
	}
	if r.Rule != nil {
		text += ": " + r.Rule.Error()
	}
	return text
}

func refuse(reason Reason) *Refusal {
	return &Refusal{Reason: reason}
}
