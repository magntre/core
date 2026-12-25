package conformance

import (
	"fmt"
	"io"
)

var unchecked = []string{
	"every rule of the token beyond a good token and a missing one",
	"the fetching and rotation of keys",
	"the certificates that a target refuses",
	"registration",
}

type report struct {
	out     io.Writer
	verbose bool
	checked int
	failed  int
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

func (r *report) end() {
	fmt.Fprintf(r.out, "\nchecked %d, failed %d\nnot checked by this version of the kit:\n", r.checked, r.failed)
	for _, what := range unchecked {
		fmt.Fprintf(r.out, "- %s\n", what)
	}
	if r.failed == 0 {
		fmt.Fprintln(r.out, "the target kept the checks of this kit")
	}
}
