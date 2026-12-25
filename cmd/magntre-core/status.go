package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/serverfiles"
)

const statusDeadline = 5 * time.Second

func askStatus(ctx context.Context, path string, running process) (string, error) {
	loaded, err := policy.Load(path)
	if err != nil {
		return "", err
	}
	server, found := loaded.Server()
	if !found {
		return "", errors.New("server: status needs this member")
	}
	certificate, err := serverfiles.Certificate(server)
	if err != nil {
		return "", err
	}
	config, err := expecting(certificate)
	if err != nil {
		return "", err
	}
	address, err := local(server.Listen)
	if err != nil {
		return "", err
	}
	if err := handshake(ctx, address, config, running); err != nil {
		return "", explain(address, err)
	}
	return fmt.Sprintf("ok: %s serves server.certificate, which expires %s", address, certificate.NotAfter.UTC().Format(time.RFC3339)), nil
}

func expecting(certificate *x509.Certificate) (*tls.Config, error) {
	var name string
	switch {
	case len(certificate.DNSNames) > 0:
		name = certificate.DNSNames[0]
	case len(certificate.IPAddresses) > 0:
		name = certificate.IPAddresses[0].String()
	default:
		return nil, errors.New("server.certificate: names no host and no address")
	}
	only := x509.NewCertPool()
	only.AddCert(certificate)
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2"},
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		RootCAs:          only,
		ServerName:       name,
	}, nil
}

func local(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	if address, err := netip.ParseAddr(host); err == nil && address.IsUnspecified() {
		host = "127.0.0.1"
		if address.Is6() {
			host = "::1"
		}
	}
	return net.JoinHostPort(host, port), nil
}

func handshake(ctx context.Context, address string, config *tls.Config, running process) error {
	ctx, cancel := context.WithTimeout(ctx, statusDeadline)
	defer cancel()
	connection, err := running.dial(ctx, "tcp", address)
	if err != nil {
		return err
	}
	secured := tls.Client(connection, config)
	defer secured.Close()
	return secured.HandshakeContext(ctx)
}

func explain(address string, err error) error {
	var another x509.UnknownAuthorityError
	if errors.As(err, &another) {
		return fmt.Errorf("%s presents another certificate than server.certificate: restart the core if the file was replaced", address)
	}
	return fmt.Errorf("%s: %w", address, err)
}
