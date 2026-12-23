package tlsprofile

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/magntre/core/internal/certs"
)

func Server(certificate tls.Certificate, callerCAs *x509.CertPool) (*tls.Config, error) {
	if callerCAs == nil {
		return nil, errors.New("tlsprofile: a server needs the CA of caller certificates")
	}
	if err := checkOwnChain(certificate.Certificate); err != nil {
		return nil, fmt.Errorf("tlsprofile: the server certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{certificate},
		ClientAuth:             tls.VerifyClientCertIfGiven,
		ClientCAs:              callerCAs,
		VerifyConnection:       verifyCaller,
	}, nil
}

func checkOwnChain(encoded [][]byte) error {
	chain := make([]*x509.Certificate, len(encoded))
	for i, der := range encoded {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		chain[i] = parsed
	}
	return certs.CheckServerChain(chain)
}

func verifyCaller(connection tls.ConnectionState) error {
	if connection.CipherSuite != tls.TLS_AES_256_GCM_SHA384 || connection.CurveID != tls.MLKEM1024 {
		return errors.New("tlsprofile: the connection is not on TLS_AES_256_GCM_SHA384 with MLKEM1024")
	}
	if len(connection.PeerCertificates) == 0 {
		return nil
	}
	refused := errors.New("tlsprofile: the caller's certificate is not verified")
	for _, chain := range connection.VerifiedChains {
		if _, refused = certs.CheckCallerChain(chain); refused == nil {
			return nil
		}
	}
	return refused
}
