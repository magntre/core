package policy

import (
	"os"
	"testing"
)

func TestTheDocumentedExampleParses(t *testing.T) {
	data, err := os.ReadFile("../../docs/operator/example.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatal(err)
	}
}
