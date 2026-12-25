package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/magntre/core/internal/conformance"
)

const (
	exitBroken = 1
	exitSetup  = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, arguments []string, out, errorsTo io.Writer) int {
	kept, err := check(ctx, arguments, out, errorsTo)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitSetup
	case err != nil:
		fmt.Fprintln(errorsTo, err)
		return exitSetup
	case !kept:
		return exitBroken
	}
	return 0
}

func check(ctx context.Context, arguments []string, out, errorsTo io.Writer) (bool, error) {
	var config conformance.Config
	flags := flag.NewFlagSet("magntre-conformance", flag.ContinueOnError)
	flags.SetOutput(errorsTo)
	flags.StringVar(&config.Dir, "dir", "", "folder that receives core-ca.pem and caller-ca.pem")
	flags.StringVar(&config.CoreHost, "core-host", "", "name or address under which the target reaches the kit")
	flags.StringVar(&config.Target, "target", "", "host:port of the target")
	flags.StringVar(&config.Audience, "audience", "", "name of the target, the audience of its tokens")
	flags.StringVar(&config.Method, "method", "", "full path of a unary method that accepts an empty message")
	flags.StringVar(&config.Tenant, "tenant", conformance.DefaultTenant, "tenant of the tokens")
	flags.DurationVar(&config.Wait, "wait", 2*time.Minute, "how long to wait for the target to fetch the keys")
	flags.BoolVar(&config.Verbose, "v", false, "list the checks that were kept too")
	listen := flags.String("listen", ":8443", "address on which the kit plays the core")
	targetCA := flags.String("target-ca", "", "PEM file of the CA of the target's certificate")
	if err := flags.Parse(arguments); err != nil {
		return false, err
	}
	if flags.NArg() > 0 || *targetCA == "" {
		return false, errors.New("magntre-conformance: -target-ca is needed, and no argument without a flag")
	}
	authorities, err := os.ReadFile(*targetCA)
	if err != nil {
		return false, fmt.Errorf("magntre-conformance: %w", err)
	}
	config.TargetCA = x509.NewCertPool()
	if !config.TargetCA.AppendCertsFromPEM(authorities) {
		return false, fmt.Errorf("magntre-conformance: %s holds no certificate", *targetCA)
	}
	config.DialsTarget = func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", config.Target)
	}
	kit, err := conformance.New(config)
	if err != nil {
		return false, err
	}
	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", *listen)
	if err != nil {
		return false, fmt.Errorf("magntre-conformance: %w", err)
	}
	return kit.Run(ctx, listener, out)
}
