package conformance

import (
	"fmt"
	"io"
)

var unchecked = []string{
	"times within a minute of the thirty seconds allowed between clocks",
	"restrictions that the target enforces, and methods other than the one given",
	"tokens that no header can carry, as one with a line break",
	"the scheduled fetch and the age of the keys, a removed key and a bad key set",
	"TLS 1.2, early data, the cipher suite, the certificates further up a chain, and what is logged",
	"what a registration holds, and how a refused one is tried again",
}

type report struct {
	out     io.Writer
	verbose bool
	checked int
	failed  int
	leftOut int
	sentAll bool
}

func (r *report) kept(name string) {
	r.checked++
	if r.verbose {
		fmt.Fprintf(r.out, "ok    %s\n", name)
	}
}

func (r *report) broken(name, how string) {
	r.checked++
	r.failed++
	fmt.Fprintf(r.out, "FAIL  %s: %s\n", name, how)
}

func (r *report) unjudged(name, why string) {
	fmt.Fprintf(r.out, "not judged: %s: %s\n", name, why)
}

func (r *report) end() {
	fmt.Fprintf(r.out, "\nchecked %d, failed %d\n", r.checked, r.failed)
	if r.sentAll {
		fmt.Fprintf(r.out, "token cases that cannot be sent from outside: %d\n", r.leftOut)
	} else {
		fmt.Fprintln(r.out, "no token case or connection check was run, because a first check failed")
	}
	fmt.Fprintln(r.out, "not checked by this version of the kit:")
	for _, what := range unchecked {
		fmt.Fprintf(r.out, "- %s\n", what)
	}
	if r.failed == 0 {
		fmt.Fprintln(r.out, "the target kept the checks of this kit")
	}
}
