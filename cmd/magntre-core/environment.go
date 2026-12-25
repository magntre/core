package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"net"
	"os"
	"os/signal"
	"strings"
)

type process struct {
	getenv func(string) string
	fips   bool
	listen func(network, address string) (net.Listener, error)
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
	notify func(chan<- os.Signal, ...os.Signal)
	ignore func(chan<- os.Signal)

	processes string
	user      int
	find      func(pid int) (handle, error)
}

type handle interface {
	Signal(os.Signal) error
	Release() error
}

func host() process {
	return process{
		getenv:    os.Getenv,
		fips:      fips140.Enabled(),
		listen:    net.Listen,
		dial:      (&net.Dialer{}).DialContext,
		notify:    signal.Notify,
		ignore:    signal.Stop,
		processes: "/proc",
		user:      os.Geteuid(),
		find:      findProcess,
	}
}

func findProcess(pid int) (handle, error) {
	found, err := os.FindProcess(pid)
	if err != nil {
		return nil, err
	}
	return found, nil
}

func refuseProcess(running process) error {
	if running.fips {
		return errors.New("the core does not run in Go's FIPS 140-3 mode (ADR 0006): remove fips140 from GODEBUG, or build without GOFIPS140")
	}
	if running.getenv("GRPC_BINARY_LOG_FILTER") != "" {
		return errors.New("GRPC_BINARY_LOG_FILTER is set, which writes requests and answers to a file: unset it")
	}
	if strings.Contains(running.getenv("GODEBUG"), "http2debug") {
		return errors.New("GODEBUG sets http2debug, which logs what connections carry: remove it")
	}
	return nil
}
