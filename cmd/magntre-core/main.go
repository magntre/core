package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc/grpclog"

	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/serverfiles"
)

const (
	usage         = "usage: magntre-core serve <file>\n       magntre-core check <file>\n       magntre-core status <file>\n       magntre-core reload [file]\n       magntre-core thumbprint < certificate.pem\n       magntre-core secret-digest < secret"
	maxInputBytes = 64 << 10
)

func main() {
	grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, os.Stderr))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, host())
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, running process) int {
	var command func() (string, error)
	switch {
	case len(args) == 2 && args[0] == "serve":
		command = func() (string, error) { return "", serve(ctx, args[1], stderr, running) }
	case len(args) == 2 && args[0] == "check":
		command = func() (string, error) { return check(args[1], running) }
	case len(args) == 2 && args[0] == "status":
		command = func() (string, error) { return askStatus(ctx, args[1], running) }
	case len(args) == 1 && args[0] == "reload":
		command = func() (string, error) { return askToReload("", running) }
	case len(args) == 2 && args[0] == "reload":
		command = func() (string, error) { return askToReload(args[1], running) }
	case len(args) == 1 && args[0] == "thumbprint":
		command = func() (string, error) { return thumbprint(stdin) }
	case len(args) == 1 && args[0] == "secret-digest":
		command = func() (string, error) { return secretDigest(stdin) }
	default:
		if len(args) > 0 {
			fmt.Fprintln(stderr, "unknown command")
		}
		fmt.Fprintln(stderr, usage)
		return 2
	}
	result, err := command()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if result != "" {
		fmt.Fprintln(stdout, result)
	}
	return 0
}

func check(path string, running process) (string, error) {
	if err := refuseProcess(running); err != nil {
		return "", err
	}
	loaded, err := policy.Load(path)
	if err != nil {
		return "", err
	}
	targets, callers := loaded.Size()
	report := []string{fmt.Sprintf("ok: targets %d, callers %d", targets, callers)}
	if server, found := loaded.Server(); found {
		now := time.Now()
		files, err := serverfiles.Load(server, now)
		if err != nil {
			return "", err
		}
		report = append(report, describe(files, now)...)
	}
	return strings.Join(report, "\n"), nil
}

func describe(files *serverfiles.Loaded, now time.Time) []string {
	lines := []string{"signing key " + files.KeyIDs[0]}
	for _, id := range files.KeyIDs[1:] {
		lines = append(lines, "published key "+id)
	}
	for _, expiry := range files.Expiries {
		verb := " expires "
		if now.After(expiry.At) {
			verb = " expired "
		}
		lines = append(lines, expiry.Place+verb+expiry.At.UTC().Format(time.RFC3339))
	}
	return lines
}

func thumbprint(stdin io.Reader) (string, error) {
	data, err := read(stdin)
	if err != nil {
		return "", err
	}
	return policy.CertificateThumbprint(data)
}

func secretDigest(stdin io.Reader) (string, error) {
	data, err := read(stdin)
	if err != nil {
		return "", err
	}
	line := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	return policy.SecretDigest(line)
}

func read(stdin io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInputBytes {
		return nil, errors.New("the input is too long")
	}
	return data, nil
}
