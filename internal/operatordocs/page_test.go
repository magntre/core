package operatordocs_test

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const published = "docs/operator"

var (
	imageExtensions = []string{".png", ".jpg", ".jpeg", ".gif", ".webp"}

	folderName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	pageName   = regexp.MustCompile(`^(?:README|[a-z0-9][a-z0-9-]*)\.md$`)
	imageName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.(?:png|jpe?g|gif|webp)$`)

	title       = regexp.MustCompile(`^# +\S`)
	fence       = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")
	backticks   = regexp.MustCompile("`+")
	autolink    = regexp.MustCompile(`<https?://[^\s<>]+>`)
	rawHTML     = regexp.MustCompile(`<[A-Za-z!/?]`)
	inlineLink  = regexp.MustCompile(`(!?)\[[^\]\n]*\]\(\s*([^)\s]+)(?:\s+"[^"\n]*")?\s*\)`)
	definedLink = regexp.MustCompile(`(?m)^ {0,3}\[[^\]\n]+\]:[ \t]*(\S+)`)
	scheme      = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*:`)
	allowed     = regexp.MustCompile(`(?i)^(?:https|mailto):`)
	address     = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`)
	reserved    = regexp.MustCompile(`(?:^|\.)(?:example\.(?:com|org|net)|example|invalid|test|localhost)$`)
	homePath    = regexp.MustCompile(`/Users/|[A-Za-z]:\\Users\\`)
)

func isPage(name string) bool { return path.Ext(name) == ".md" }

func isImage(name string) bool {
	return slices.Contains(imageExtensions, strings.ToLower(path.Ext(name)))
}

func problems(repository fs.FS, folder string) ([]string, error) {
	var found, files []string
	err := fs.WalkDir(repository, folder, func(file string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.Type()&fs.ModeSymlink != 0:
			found = append(found, file+": must not be a symbolic link")
		case !entry.IsDir() && (isPage(file) || isImage(file)):
			files = append(files, strings.TrimPrefix(file, folder+"/"))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(files, isPage) {
		found = append(found, "the folder holds no page")
	}
	for _, file := range files {
		found = append(found, nameProblems(file)...)
		if !isPage(file) {
			continue
		}
		text, err := fs.ReadFile(repository, path.Join(folder, file))
		if err != nil {
			return nil, err
		}
		for _, problem := range pageProblems(repository, folder, file, string(text), files) {
			found = append(found, file+": "+problem)
		}
	}
	return found, nil
}

func nameProblems(file string) []string {
	parts := strings.Split(file, "/")
	name := parts[len(parts)-1]
	var found []string
	for _, part := range parts[:len(parts)-1] {
		if !folderName.MatchString(part) {
			found = append(found, file+": folder name must be lowercase letters, digits and hyphens")
		}
	}
	if (isPage(name) && !pageName.MatchString(name)) || (!isPage(name) && !imageName.MatchString(name)) {
		found = append(found, file+": file name must be lowercase letters, digits and hyphens")
	}
	return found
}

func pageProblems(repository fs.FS, folder, page, text string, files []string) []string {
	var found []string
	switch {
	case strings.HasPrefix(text, "---"):
		found = append(found, "must not start with front matter")
	case !title.MatchString(text):
		found = append(found, `must start with a "# Title" line`)
	}
	masked := maskCode(text)
	if rawHTML.MatchString(autolink.ReplaceAllString(masked, " ")) {
		found = append(found, "must not contain raw HTML")
	}
	for _, match := range inlineLink.FindAllStringSubmatch(masked, -1) {
		if problem := linkProblem(repository, folder, page, match[2], match[1] == "!", files); problem != "" {
			found = append(found, problem)
		}
	}
	for _, match := range definedLink.FindAllStringSubmatch(masked, -1) {
		if problem := linkProblem(repository, folder, page, match[1], isImage(match[1]), files); problem != "" {
			found = append(found, problem)
		}
	}
	return append(found, personalProblems(text)...)
}

func personalProblems(text string) []string {
	var found []string
	for _, match := range address.FindAllString(text, -1) {
		if name, domain, _ := strings.Cut(match, "@"); name != "noreply" && !reserved.MatchString(domain) {
			found = append(found, "must not contain the email address "+match)
		}
	}
	if homePath.MatchString(text) {
		found = append(found, "must not contain a home directory path")
	}
	return found
}

func maskCode(text string) string {
	lines := strings.Split(text, "\n")
	open := ""
	for i, line := range lines {
		marks := fence.FindStringSubmatch(line)
		switch {
		case open != "":
			if marks != nil && strings.HasPrefix(marks[1], open) && strings.TrimSpace(marks[2]) == "" {
				open = ""
			}
			lines[i] = ""
		case marks != nil:
			open = marks[1]
			lines[i] = ""
		default:
			lines[i] = maskSpans(line)
		}
	}
	return strings.Join(lines, "\n")
}

func maskSpans(line string) string {
	runs := backticks.FindAllStringIndex(line, -1)
	masked := []byte(line)
	for i := 0; i < len(runs); i++ {
		for j := i + 1; j < len(runs); j++ {
			if runs[j][1]-runs[j][0] == runs[i][1]-runs[i][0] {
				for k := runs[i][0]; k < runs[j][1]; k++ {
					masked[k] = ' '
				}
				i = j
				break
			}
		}
	}
	return string(masked)
}

func linkProblem(repository fs.FS, folder, page, target string, image bool, files []string) string {
	switch {
	case strings.HasPrefix(target, "#"):
		return ""
	case scheme.MatchString(target):
		if allowed.MatchString(target) {
			return ""
		}
		return fmt.Sprintf("link %s must be https or mailto", target)
	case strings.HasPrefix(target, "/"):
		return fmt.Sprintf("link %s must be relative", target)
	}
	location := target
	if end := strings.IndexAny(location, "#?"); end >= 0 {
		location = location[:end]
	}
	inFolder := path.Join(path.Dir(page), location)
	listed := slices.Contains(files, inFolder)
	switch {
	case image && (!listed || !isImage(inFolder)):
		return fmt.Sprintf("image %s is not an image in the folder", target)
	case image:
		return ""
	case listed && isImage(inFolder):
		return fmt.Sprintf("link %s must lead to a page, not an image", target)
	case listed:
		return ""
	case isImage(inFolder):
		return fmt.Sprintf("link %s leads to an image outside the folder", target)
	}
	if info, err := fs.Stat(repository, path.Join(folder, path.Dir(page), location)); err != nil || info.IsDir() {
		return fmt.Sprintf("link %s does not lead to a file of this repository", target)
	}
	return ""
}

func TestTheOperatorPagesKeepTheSitesPageContract(t *testing.T) {
	found, err := problems(os.DirFS("../.."), published)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range found {
		t.Error(problem)
	}
}

func TestThePageContract(t *testing.T) {
	page := func(text string) fstest.MapFS {
		return fstest.MapFS{
			"docs/operator/README.md":   {Data: []byte(text)},
			"docs/operator/other.md":    {Data: []byte("# Other\n")},
			"docs/operator/picture.png": {},
			"docs/spec/api.md":          {Data: []byte("# API\n")},
			"docs/spec/picture.png":     {},
		}
	}
	with := func(file string, mode fs.FileMode) fstest.MapFS {
		files := page("# Title\n")
		files[file] = &fstest.MapFile{Data: []byte("# Added\n"), Mode: mode}
		return files
	}
	for _, c := range []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"accepted links", page("# Title\n\n[a](other.md#x) [b](#y) [c](../spec/api.md) ![d](picture.png) [e](https://example.com/) <https://example.com/>\n"), ""},
		{"markup in code", page("# Title\n\nRun `serve <file>`.\n\n```sh\nserve <file> [x](/y)\n```\n\n~~~~\n<b>\n~~~~\n"), ""},
		{"front matter", page("---\ntitle: x\n---\n"), "front matter"},
		{"no title", page("Text\n"), `"# Title" line`},
		{"raw HTML", page("# Title\n\n<b>bold</b>\n"), "raw HTML"},
		{"raw HTML inside a link in brackets", page("# Title\n\n<https://example.com/<b>\n"), "raw HTML"},
		{"an indented block", page("# Title\n\n    serve <file>\n"), "raw HTML"},
		{"after a closed fence", page("# Title\n\n```\nx\n```\n<b>\n"), "raw HTML"},
		{"another scheme", page("# Title\n\n[a](http://example.com/)\n"), "https or mailto"},
		{"an absolute link", page("# Title\n\n[a](/docs/spec/api.md)\n"), "must be relative"},
		{"a missing file", page("# Title\n\n[a](../spec/token.md)\n"), "does not lead to a file"},
		{"a link out of the repository", page("# Title\n\n[a](../../../x.md)\n"), "does not lead to a file"},
		{"a defined link", page("# Title\n\n[a]: gone.md\n"), "does not lead to a file"},
		{"an image outside the folder", page("# Title\n\n![a](../spec/api.md)\n"), "not an image in the folder"},
		{"a link to an image", page("# Title\n\n[a](picture.png)\n"), "not an image"},
		{"a link to a directory", page("# Title\n\n[a](../spec)\n"), "does not lead to a file"},
		{"a link to an image outside the folder", page("# Title\n\n[a](../spec/picture.png)\n"), "image outside the folder"},
		{"an email address", page("# Title\n\n`someone@Example.com`\n"), "email address"},
		{"accepted addresses", page("# Title\n\nsomeone@example.com noreply@Example.org\n"), ""},
		{"a home directory path", page("# Title\n\n`/Users/<name>`\n"), "home directory path"},
		{"a file name", with("docs/operator/Setup.md", 0), "file name"},
		{"a folder name", with("docs/operator/Sub/page.md", 0), "folder name"},
		{"a symbolic link", with("docs/operator/link.md", fs.ModeSymlink), "symbolic link"},
		{"no page", fstest.MapFS{"docs/operator/picture.png": {}}, "holds no page"},
	} {
		t.Run(c.name, func(t *testing.T) {
			found, err := problems(c.files, published)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(found, "\n")
			if c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Errorf("problems %q, want %q", got, c.want)
			}
		})
	}
}
