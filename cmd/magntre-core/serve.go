package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/server"
	"github.com/magntre/core/internal/serverfiles"
)

const drain = 5 * time.Second

func serve(ctx context.Context, path string, logs io.Writer, running process) error {
	if err := refuseProcess(running); err != nil {
		return err
	}
	loaded, err := policy.Load(path)
	if err != nil {
		return err
	}
	configured, found := loaded.Server()
	if !found {
		return errors.New("server: serve needs this member")
	}
	files, err := serverfiles.Load(configured, time.Now())
	if err != nil {
		return err
	}
	authenticator, err := authn.New(loaded, time.Now)
	if err != nil {
		return err
	}
	targets := registry.New(loaded.Declarations())
	minter, err := mint.New(loaded.Issuer(), files.Signer, targets, time.Now)
	if err != nil {
		return err
	}
	report, err := server.NewReporter(slog.New(slog.NewJSONHandler(logs, nil)), time.Now)
	if err != nil {
		return err
	}
	settings := server.Settings{TLS: files.TLS, KeySet: files.KeySet, KeyIDs: files.KeyIDs, Expiries: files.Expiries, Drain: drain}
	serving, err := server.New(settings, authenticator, minter, targets, report)
	if err != nil {
		return err
	}
	listener, err := running.listen("tcp", configured.Listen)
	if err != nil {
		return err
	}
	return serving.Serve(ctx, listener)
}
