package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "unknown command")
	}
	fmt.Fprintln(stderr, "usage: magntre-core <command>")
	return 2
}
