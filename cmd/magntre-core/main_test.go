package main

import (
	"strings"
	"testing"
)

func TestRunRefusesWithoutEchoingArguments(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":      nil,
		"unknown command": {"unexpected-input"},
	} {
		t.Run(name, func(t *testing.T) {
			var stderr strings.Builder

			if code := run(args, &stderr); code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			if got := stderr.String(); !strings.Contains(got, "usage:") || strings.Contains(got, "unexpected-input") {
				t.Errorf("stderr = %q", got)
			}
		})
	}
}
