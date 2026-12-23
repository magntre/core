package main

import (
	"crypto/fips140"
	"errors"
	"os"
	"strings"
)

type process struct {
	getenv func(string) string
	fips   bool
}

func host() process {
	return process{getenv: os.Getenv, fips: fips140.Enabled()}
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
