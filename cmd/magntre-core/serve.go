package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/magntre/core/internal/authn"
	"github.com/magntre/core/internal/mint"
	"github.com/magntre/core/internal/registry"
	"github.com/magntre/core/internal/server"
	"github.com/magntre/core/internal/serverfiles"
)

const drain = 5 * time.Second

func serve(ctx context.Context, path string, logs io.Writer, running process) error {
	if err := refuseProcess(running); err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	running.notify(signals, syscall.SIGHUP)
	defer running.ignore(signals)
	loaded, digest, err := load(path)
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
	callers := &directory{}
	callers.current.Store(loaded)
	authenticator, err := authn.New(callers, time.Now)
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
	reloading := &reloader{path: path, issuer: loaded.Issuer(), server: configured, callers: callers, targets: targets, report: report}
	targetCount, callerCount := loaded.Size()
	report.ConfigurationRead(digest, targetCount, callerCount)

	var waiting sync.WaitGroup
	defer waiting.Wait()
	watched, unwatch := context.WithCancel(ctx)
	defer unwatch()
	waiting.Go(func() { reloading.on(watched, signals) })
	return serving.Serve(ctx, listener)
}
