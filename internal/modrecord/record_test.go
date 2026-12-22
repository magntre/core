package modrecord

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const (
	moduleFile = "../../go.mod"
	recordFile = "../../docs/dev/licenses.md"
	heading    = "\n## Record\n"
)

var (
	approved = []string{"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC"}
	columns  = []string{"Module", "Version", "License", "Reason"}
)

type moduleInfo struct {
	Require []struct {
		Path     string
		Version  string
		Indirect bool
	}
	Replace []struct{}
}

type row struct {
	version string
	license string
	reason  string
}

func recorded(document string) (map[string]row, []string) {
	_, section, found := strings.Cut(document, heading)
	if !found {
		return nil, []string{"the record has no Record section"}
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var table [][]string
	for line := range strings.Lines(section) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		table = append(table, cells)
	}
	if len(table) < 2 || !slices.Equal(table[0], columns) || strings.Trim(strings.Join(table[1], ""), "-:") != "" {
		return nil, []string{"the Record section has no table of " + strings.Join(columns, ", ")}
	}
	rows := map[string]row{}
	var problems []string
	for _, cells := range table[2:] {
		if len(cells) != len(columns) {
			problems = append(problems, fmt.Sprintf("a row has %d cells: %v", len(cells), cells))
			continue
		}
		if _, twice := rows[cells[0]]; twice {
			problems = append(problems, cells[0]+" has two rows")
		}
		rows[cells[0]] = row{version: cells[1], license: cells[2], reason: cells[3]}
	}
	return rows, problems
}

func compare(info moduleInfo, document string) []string {
	rows, problems := recorded(document)
	if len(info.Replace) > 0 {
		problems = append(problems, "go.mod replaces a module")
	}
	for _, required := range info.Require {
		entry, found := rows[required.Path]
		delete(rows, required.Path)
		switch {
		case !found:
			problems = append(problems, required.Path+" has no row")
			continue
		case entry.version != required.Version:
			problems = append(problems, required.Path+" is recorded at another version than "+required.Version)
		}
		if !slices.Contains(approved, entry.license) {
			problems = append(problems, required.Path+" has a license that is not approved")
		}
		if !required.Indirect && entry.reason == "" {
			problems = append(problems, required.Path+" is direct and has no reason")
		}
	}
	for _, path := range slices.Sorted(maps.Keys(rows)) {
		problems = append(problems, path+" has a row and is not required")
	}
	return problems
}

func readModule(t *testing.T, path string) moduleInfo {
	t.Helper()
	output, err := exec.Command("go", "mod", "edit", "-json", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	var info moduleInfo
	if err := json.Unmarshal(output, &info); err != nil {
		t.Fatal(err)
	}
	return info
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func keyTestCacheOn(t *testing.T, path string) {
	t.Helper()
	read(t, path)
}

func TestEveryModuleIsRecorded(t *testing.T) {
	keyTestCacheOn(t, moduleFile)

	for _, problem := range compare(readModule(t, moduleFile), read(t, recordFile)) {
		t.Error(problem)
	}
}

func TestCompare(t *testing.T) {
	module := `module example.test/m

go 1.27.5

require example.test/direct v1.2.3

require (
	example.test/indirect v0.1.0 // indirect
)

replace example.test/direct => ../fork
`
	const (
		head     = "# Licenses\n\n## Record\n\nText.\n\n| Module | Version | License | Reason |\n|---|---|---|---|\n"
		direct   = "| example.test/direct | v1.2.3 | MIT | needed |\n"
		indirect = "| example.test/indirect | v0.1.0 | ISC | |\n"
	)
	path := t.TempDir() + "/go.mod"
	if err := os.WriteFile(path, []byte(module), 0o600); err != nil {
		t.Fatal(err)
	}
	replaced := readModule(t, path)
	required := replaced
	required.Replace = nil
	cases := map[string]struct {
		module moduleInfo
		record string
		want   string
	}{
		"as recorded":     {required, head + direct + indirect, ""},
		"no modules":      {moduleInfo{}, head, ""},
		"later section":   {required, head + direct + indirect + "\n## Other\n\n| a | b |\n", ""},
		"missing row":     {required, head + direct, "example.test/indirect has no row"},
		"extra row":       {required, head + direct + indirect + "| example.test/gone | v1.0.0 | MIT | |\n", "gone has a row and is not required"},
		"two rows":        {required, head + direct + direct + indirect, "example.test/direct has two rows"},
		"other version":   {required, head + strings.Replace(direct, "v1.2.3", "v1.2.4", 1) + indirect, "another version"},
		"other license":   {required, head + direct + strings.Replace(indirect, "ISC", "GPL-3.0", 1), "not approved"},
		"no license":      {required, head + direct + strings.Replace(indirect, "ISC", "", 1), "not approved"},
		"no reason":       {required, head + strings.Replace(direct, "needed", "", 1) + indirect, "direct and has no reason"},
		"short row":       {required, head + direct + indirect + "| a | b |\n", "a row has 2 cells"},
		"no section":      {required, "# Licenses\n", "no Record section"},
		"no table":        {required, "\n## Record\n\nNo modules.\n", "no table"},
		"no separator":    {required, strings.Replace(head, "|---|---|---|---|\n", "", 1) + direct + indirect, "no table"},
		"replaced module": {replaced, head + direct + indirect, "replaces"},
	}
	for name, test := range cases {
		got := strings.Join(compare(test.module, test.record), "; ")

		if (test.want == "") != (got == "") || !strings.Contains(got, test.want) {
			t.Errorf("%s: problems %q, want %q", name, got, test.want)
		}
	}
}
