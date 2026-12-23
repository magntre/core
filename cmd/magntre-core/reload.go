package main

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"sync/atomic"

	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/internal/registry"
)

type declarer interface {
	Declare(targets []registry.Target) (dropped []string)
}

type reporter interface {
	ConfigurationReloaded(digest string, targets, callers int, dropped []string)
	ConfigurationRefused(digest string, err error)
}

type directory struct {
	current atomic.Pointer[policy.Policy]
}

func (d *directory) CallerOfCertificate(thumbprint string) (*policy.Caller, bool) {
	return d.current.Load().CallerOfCertificate(thumbprint)
}

func (d *directory) CallerOfSecret(digest string) (*policy.Caller, bool) {
	return d.current.Load().CallerOfSecret(digest)
}

type reloader struct {
	path    string
	issuer  string
	server  policy.Server
	callers *directory
	targets declarer
	report  reporter
}

func (r *reloader) on(ctx context.Context, signals <-chan os.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			r.reload()
		}
	}
}

func (r *reloader) reload() {
	loaded, digest, err := load(r.path)
	if err == nil {
		err = r.restartOnly(loaded)
	}
	if err != nil {
		r.report.ConfigurationRefused(digest, err)
		return
	}
	r.callers.current.Store(loaded)
	dropped := r.targets.Declare(loaded.Declarations())
	targets, callers := loaded.Size()
	r.report.ConfigurationReloaded(digest, targets, callers, dropped)
}

func (r *reloader) restartOnly(loaded *policy.Policy) error {
	var problems []error
	if server, found := loaded.Server(); !found || !reflect.DeepEqual(server, r.server) {
		problems = append(problems, errors.New("server: a change of this member takes a restart"))
	}
	if loaded.Issuer() != r.issuer {
		problems = append(problems, errors.New("issuer: a change of this member takes a restart"))
	}
	return errors.Join(problems...)
}

func load(path string) (*policy.Policy, string, error) {
	data, err := policy.Read(path)
	if err != nil {
		return nil, "", err
	}
	sum := sha512.Sum384(data)
	loaded, err := policy.Parse(data)
	return loaded, hex.EncodeToString(sum[:]), err
}
