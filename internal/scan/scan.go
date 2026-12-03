// Package scan finds hardening problems in CI configuration files.
// It is line based, reads files only, never uses the network and never
// resolves action references against a remote.
package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// InputError marks a problem with the input (exit code 2).
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

// Finding is one problem in one file.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	CI       string `json:"ci"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
	Fix      string `json:"fix"`
}

// Edit is a mechanical change that keeps the file valid.
type Edit struct {
	Line    int // 1-based line of the original file
	Replace bool
	Text    string // may hold several lines separated by newline
}

// Source is one CI file loaded in memory.
type Source struct {
	Path  string
	CI    string
	Lines []string
}

// Result is the outcome of a scan.
type Result struct {
	Files    []string
	Findings []Finding
	Edits    map[string][]Edit
	Sources  map[string]*Source
}

var validCI = map[string]bool{"auto": true, "github": true, "gitlab": true, "azure": true, "jenkins": true}

// ValidCI reports whether name is an accepted --ci value.
func ValidCI(name string) bool { return validCI[name] }

func detect(path string) string {
	b := strings.ToLower(filepath.Base(path))
	switch {
	case strings.HasPrefix(b, "jenkinsfile"):
		return "jenkins"
	case strings.Contains(b, "gitlab"):
		return "gitlab"
	case strings.Contains(b, "azure"):
		return "azure"
	}
	return "github"
}

// Discover lists the CI files under path.
func Discover(path, ci string) ([]Source, error) {
	if !validCI[ci] {
		return nil, &InputError{"unknown --ci value " + ci}
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, &InputError{"cannot read " + path}
	}
	var paths [][2]string
	if !st.IsDir() {
		kind := ci
		if kind == "auto" {
			kind = detect(path)
		}
		paths = append(paths, [2]string{path, kind})
	} else {
		add := func(p, kind string) {
			if ci != "auto" && ci != kind {
				return
			}
			if s, e := os.Stat(p); e == nil && !s.IsDir() {
				paths = append(paths, [2]string{p, kind})
			}
		}
		for _, pat := range []string{"*.yml", "*.yaml"} {
			m, _ := filepath.Glob(filepath.Join(path, ".github", "workflows", pat))
			sort.Strings(m)
			for _, p := range m {
				add(p, "github")
			}
		}
		add(filepath.Join(path, ".gitlab-ci.yml"), "gitlab")
		add(filepath.Join(path, "azure-pipelines.yml"), "azure")
		add(filepath.Join(path, "Jenkinsfile"), "jenkins")
	}
	if len(paths) == 0 {
		return nil, &InputError{"no CI files found under " + path}
	}
	var out []Source
	for _, p := range paths {
		raw, err := os.ReadFile(p[0])
		if err != nil {
			return nil, &InputError{"cannot read " + p[0]}
		}
		if !utf8.Valid(raw) || strings.ContainsRune(string(raw), 0) {
			return nil, &InputError{p[0] + ": not a UTF-8 text file"}
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		text = strings.TrimSuffix(text, "\n")
		out = append(out, Source{Path: filepath.ToSlash(p[0]), CI: p[1], Lines: strings.Split(text, "\n")})
	}
	return out, nil
}

// Run scans every source.
func Run(srcs []Source) *Result {
	r := &Result{Edits: map[string][]Edit{}, Sources: map[string]*Source{}}
	for i := range srcs {
		s := &srcs[i]
		r.Files = append(r.Files, s.Path)
		r.Sources[s.Path] = s
		f, e := ScanSource(s)
		r.Findings = append(r.Findings, f...)
		if len(e) > 0 {
			r.Edits[s.Path] = e
		}
	}
	sort.Strings(r.Files)
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.ID < b.ID
	})
	return r
}

// ScanSource applies the rules that fit the CI system of s.
func ScanSource(s *Source) ([]Finding, []Edit) {
	var fs []Finding
	var es []Edit
	switch s.CI {
	case "github":
		fs, es = scanGithub(s)
	case "gitlab":
		fs = scanGitlab(s)
	case "azure":
		fs = scanAzure(s)
	case "jenkins":
		fs = scanJenkins(s)
	}
	f6, e6 := dangerous(s)
	fs = append(fs, f6...)
	es = append(es, e6...)
	return fs, es
}

var severity = map[string]string{
	"R01": "medium", "R02": "medium", "R03": "critical", "R04": "high",
	"R05": "high", "R06": "high", "R07": "medium",
}

func mk(s *Source, id string, line int, msg, fix string) Finding {
	return Finding{ID: "SK006-" + id, Severity: severity[id], CI: s.CI, File: s.Path, Line: line, Message: msg, Fix: fix}
}

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

// code returns the line, or an empty string when it is a comment.
func code(s *Source, i int) string {
	t := strings.TrimSpace(s.Lines[i])
	if strings.HasPrefix(t, "#") || (s.CI == "jenkins" && strings.HasPrefix(t, "//")) {
		return ""
	}
	return s.Lines[i]
}

var (
	reTop      = regexp.MustCompile(`^permissions:`)
	reJobs     = regexp.MustCompile(`^jobs:`)
	reAnyPerm  = regexp.MustCompile(`^\s+permissions:`)
	reWriteAll = regexp.MustCompile(`^(\s*)permissions:\s*write-all\s*$`)
	reUses     = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*['"]?([^'"\s#]+)`)
	reSHA      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	rePRT      = regexp.MustCompile(`\bpull_request_target\b`)
	reHeadRef  = regexp.MustCompile(`^\s*(?:-\s+)?(ref|repository):.*(github\.event\.pull_request\.head\.|github\.head_ref|refs/pull/)`)
	reRun      = regexp.MustCompile(`^(\s*)(-\s+)?run:\s*(.*)$`)
	reInject   = regexp.MustCompile(`\$\{\{\s*(github\.event\.|github\.head_ref)`)
	reSteps    = regexp.MustCompile(`^\s*steps:\s*$`)
	reAgent    = regexp.MustCompile(`(?i)(anthropics/claude-code-action|run-gemini-cli|openai/codex|(^|[\s|;&"'])(claude|codex|gemini|aider|cursor-agent|opencode)(\s|$))`)
	reSecret   = regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`)
	reLiteral  = regexp.MustCompile(`(ghp_|github_pat_|sk-ant-|sk-|AKIA)[A-Za-z0-9_-]{8,}`)
	reDanger   = regexp.MustCompile(`--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b|--approval-mode[= ]yolo|--permission-mode[= ]bypassPermissions|danger-full-access`)
)

var providerKeys = map[string]bool{
	"GITHUB_TOKEN": true, "ANTHROPIC_API_KEY": true, "OPENAI_API_KEY": true,
	"GEMINI_API_KEY": true, "GOOGLE_API_KEY": true, "CLAUDE_CODE_OAUTH_TOKEN": true,
}

// Mask shows 4 characters of a secret followed by four stars.
func Mask(s string) string {
	if len(s) <= 4 {
		return "****"
	}
	return s[:4] + "****"
}

func scanGithub(s *Source) ([]Finding, []Edit) {
	var fs []Finding
	var es []Edit
	top, jobs, anyPerm, prt := -1, -1, false, false
	for i := range s.Lines {
		c := code(s, i)
		if c == "" {
			continue
		}
		switch {
		case reTop.MatchString(c):
			top = i
		case reJobs.MatchString(c):
			jobs = i
		case reAnyPerm.MatchString(c):
			anyPerm = true
		}
		if rePRT.MatchString(c) {
			prt = true
		}
	}
	// R01
	for i := range s.Lines {
		if m := reWriteAll.FindStringSubmatch(code(s, i)); m != nil {
			fs = append(fs, mk(s, "R01", i+1, "permissions: write-all gives the token full write access",
				"Replace write-all with the narrowest scopes, starting from contents: read."))
			es = append(es, Edit{Line: i + 1, Replace: true, Text: m[1] + "permissions:\n" + m[1] + "  contents: read"})
		}
	}
	if top == -1 && !anyPerm && jobs != -1 {
		fs = append(fs, mk(s, "R01", jobs+1, "no permissions: block, so the token keeps the repository default scopes",
			"Add a top-level permissions: contents: read and widen per job only where needed."))
		es = append(es, Edit{Line: jobs + 1, Text: "permissions:\n  contents: read\n"})
	}
	// R02 and R03
	for i := range s.Lines {
		c := code(s, i)
		if c == "" {
			continue
		}
		if m := reUses.FindStringSubmatch(c); m != nil {
			v := m[1]
			if strings.HasPrefix(v, "./") || strings.HasPrefix(v, "docker://") {
				continue
			}
			at := strings.LastIndex(v, "@")
			if at < 0 || !reSHA.MatchString(v[at+1:]) {
				fs = append(fs, mk(s, "R02", i+1, "action "+v+" is not pinned to a full commit SHA",
					"Pin to the 40 character commit SHA and keep the tag in a trailing comment."))
				if !strings.Contains(c, "#") {
					es = append(es, Edit{Line: i + 1, Replace: true, Text: c + " # TODO pin to a full commit SHA"})
				}
			}
		}
		if prt && reHeadRef.MatchString(c) {
			fs = append(fs, mk(s, "R03", i+1, "pull_request_target checks out code from the pull request",
				"Do not check out PR code in a privileged workflow. Use pull_request, or split the untrusted build from the privileged step."))
		}
	}
	// R04
	for i := 0; i < len(s.Lines); i++ {
		c := code(s, i)
		m := reRun.FindStringSubmatch(c)
		if m == nil {
			continue
		}
		key := len(m[1]) + len(m[2])
		rest := strings.TrimSpace(m[3])
		if strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, ">") {
			for j := i + 1; j < len(s.Lines); j++ {
				if strings.TrimSpace(s.Lines[j]) != "" && indent(s.Lines[j]) <= key {
					break
				}
				if reInject.MatchString(s.Lines[j]) {
					fs = append(fs, injectFinding(s, j+1))
				}
				i = j
			}
		} else if reInject.MatchString(rest) {
			fs = append(fs, injectFinding(s, i+1))
		}
	}
	// R05
	for _, st := range steps(s) {
		var agent bool
		for i := st[0]; i <= st[1]; i++ {
			if reAgent.MatchString(code(s, i)) {
				agent = true
			}
		}
		if !agent {
			continue
		}
		for i := st[0]; i <= st[1]; i++ {
			c := code(s, i)
			for _, m := range reSecret.FindAllStringSubmatch(c, -1) {
				if !providerKeys[m[1]] {
					fs = append(fs, mk(s, "R05", i+1, "secret "+m[1]+" is exposed to an agent step",
						"Give the agent step only its model key. Pass other secrets to a later, non-agent step."))
				}
			}
			if m := reLiteral.FindString(c); m != "" {
				fs = append(fs, mk(s, "R05", i+1, "literal credential "+Mask(m)+" in an agent step",
					"Remove the literal and read it from the secret store."))
			}
		}
	}
	return fs, es
}

func injectFinding(s *Source, line int) Finding {
	return mk(s, "R04", line, "attacker-controlled expression is expanded inside a run: script",
		"Move the expression to an env: entry and read it as a quoted shell variable.")
}

// steps returns the [start,end] line indexes of each step.
func steps(s *Source) [][2]int {
	var out [][2]int
	for i := range s.Lines {
		if !reSteps.MatchString(code(s, i)) {
			continue
		}
		k := indent(s.Lines[i])
		start, si := -1, -1
		for j := i + 1; j < len(s.Lines); j++ {
			l := s.Lines[j]
			if strings.TrimSpace(l) == "" || code(s, j) == "" {
				continue
			}
			if indent(l) <= k && !strings.HasPrefix(strings.TrimSpace(l), "- ") {
				break
			}
			if indent(l) <= k {
				break
			}
			if si == -1 && strings.HasPrefix(strings.TrimSpace(l), "- ") {
				si = indent(l)
			}
			if si != -1 && indent(l) == si && strings.HasPrefix(strings.TrimSpace(l), "- ") {
				if start != -1 {
					out = append(out, [2]int{start, j - 1})
				}
				start = j
			}
			if j == len(s.Lines)-1 && start != -1 {
				out = append(out, [2]int{start, j})
				start = -1
			}
		}
		if start != -1 {
			end := i + 1
			for j := i + 1; j < len(s.Lines); j++ {
				if strings.TrimSpace(s.Lines[j]) != "" && indent(s.Lines[j]) <= k {
					break
				}
				end = j
			}
			out = append(out, [2]int{start, end})
		}
	}
	return out
}

// dangerous implements R06 for every CI system.
func dangerous(s *Source) ([]Finding, []Edit) {
	var fs []Finding
	var es []Edit
	for i := range s.Lines {
		c := code(s, i)
		loc := reDanger.FindString(c)
		if loc == "" {
			continue
		}
		fs = append(fs, mk(s, "R06", i+1, "agent runs with approvals disabled ("+loc+")",
			"Remove the flag and allow only the tools the job needs."))
		if strings.HasPrefix(loc, "--") && strings.Contains(c, " "+loc) && !strings.Contains(c, loc+"=") {
			es = append(es, Edit{Line: i + 1, Replace: true, Text: strings.Replace(c, " "+loc, "", 1)})
		}
	}
	return fs, es
}

var (
	reGLInject = regexp.MustCompile(`\$\{?(CI_MERGE_REQUEST_TITLE|CI_MERGE_REQUEST_DESCRIPTION|CI_COMMIT_MESSAGE|CI_COMMIT_DESCRIPTION|CI_COMMIT_TITLE|CI_MERGE_REQUEST_SOURCE_BRANCH_NAME|CI_COMMIT_REF_NAME)\b`)
	reGLSecret = regexp.MustCompile(`\$\{?[A-Z0-9_]*(TOKEN|KEY|SECRET|PASSWORD)\b`)
	reTags     = regexp.MustCompile(`^\s+tags:`)
	reScript   = regexp.MustCompile(`^\s*(?:before_|after_)?script:`)
)

func scanGitlab(s *Source) []Finding {
	var fs []Finding
	tags, script, protected := false, false, false
	secretLine := 0
	for i := range s.Lines {
		c := code(s, i)
		if c == "" {
			continue
		}
		if reTags.MatchString(c) {
			tags = true
		}
		if reScript.MatchString(c) {
			script = true
		}
		if strings.Contains(c, "CI_COMMIT_REF_PROTECTED") || strings.Contains(c, "protected") {
			protected = true
		}
		if secretLine == 0 && reGLSecret.MatchString(c) {
			secretLine = i + 1
		}
		t := strings.TrimSpace(c)
		if strings.HasPrefix(t, "- ") && !strings.Contains(t, "if:") && reGLInject.MatchString(t) {
			fs = append(fs, mk(s, "R04", i+1, "attacker-controlled GitLab variable is expanded in a script line",
				"Pass it through a quoted variable and validate it before use."))
		}
	}
	if script && !tags {
		fs = append(fs, mk(s, "R07", 1, "no tags: on any job, so jobs run on shared runners",
			"Add tags: that select a dedicated runner for jobs that run agents."))
	}
	if secretLine > 0 && !protected {
		fs = append(fs, mk(s, "R07", secretLine, "secret-like variable is used but nothing limits it to protected refs",
			"Mark the variable protected and gate the job with CI_COMMIT_REF_PROTECTED."))
	}
	return fs
}

var reAzMap = regexp.MustCompile(`^\s*[A-Za-z_][A-Za-z0-9_]*:\s*\$\(`)

var reAzInject = regexp.MustCompile(`\$\((System\.PullRequest\.SourceBranch(Name)?|Build\.SourceBranchName|Build\.SourceBranch|Build\.SourceVersionMessage)\)`)

func scanAzure(s *Source) []Finding {
	var fs []Finding
	for i := range s.Lines {
		c := code(s, i)
		t := strings.TrimSpace(c)
		if t == "" || strings.HasPrefix(t, "condition:") || strings.HasPrefix(t, "displayName:") || reAzMap.MatchString(c) {
			continue
		}
		if reAzInject.MatchString(c) {
			fs = append(fs, mk(s, "R04", i+1, "attacker-controlled Azure variable is expanded inside a script",
				"Map it to an environment variable and read it as a quoted shell variable."))
		}
	}
	return fs
}

var (
	reJKSh      = regexp.MustCompile(`\bsh\s*\(?\s*("""|")`)
	reJKInject  = regexp.MustCompile(`\$\{?(env\.(CHANGE_[A-Z_]+|BRANCH_NAME|GIT_BRANCH)|params\.[A-Za-z0-9_]+)`)
	reJKLibrary = regexp.MustCompile(`@Library\(\s*['"]([^'"@]+)(?:@([^'"]+))?['"]`)
)

func scanJenkins(s *Source) []Finding {
	var fs []Finding
	inBlock := false
	for i := range s.Lines {
		c := code(s, i)
		if c == "" {
			continue
		}
		if m := reJKLibrary.FindStringSubmatch(c); m != nil && !reSHA.MatchString(m[2]) {
			fs = append(fs, mk(s, "R02", i+1, "shared library "+m[1]+" is not pinned to a full commit SHA",
				"Pin the library version to a commit SHA."))
		}
		bad := false
		if inBlock {
			bad = reJKInject.MatchString(c)
			if strings.Contains(c, `"""`) {
				inBlock = false
			}
		} else if m := reJKSh.FindStringSubmatch(c); m != nil {
			bad = reJKInject.MatchString(c)
			if m[1] == `"""` && strings.Count(c, `"""`) == 1 {
				inBlock = true
			}
		}
		if bad {
			fs = append(fs, mk(s, "R04", i+1, "Groovy interpolation puts attacker-controlled data into a sh step",
				"Use a single-quoted sh step and pass the value as an environment variable."))
		}
	}
	return fs
}

// Apply returns the lines of a source after its edits.
func Apply(s *Source, edits []Edit) []string {
	by := map[int][]Edit{}
	for _, e := range edits {
		by[e.Line] = append(by[e.Line], e)
	}
	var out []string
	for i, l := range s.Lines {
		replaced := false
		for _, e := range by[i+1] {
			if !e.Replace {
				out = append(out, strings.Split(strings.TrimSuffix(e.Text, "\n"), "\n")...)
				if strings.HasSuffix(e.Text, "\n") {
					out = append(out, "")
				}
			}
		}
		for _, e := range by[i+1] {
			if e.Replace && !replaced {
				out = append(out, strings.Split(e.Text, "\n")...)
				replaced = true
			}
		}
		if !replaced {
			out = append(out, l)
		}
	}
	return out
}

// Patch renders the edits as a unified diff with zero context.
func (r *Result) Patch() string {
	var b strings.Builder
	for _, f := range r.Files {
		edits := r.Edits[f]
		if len(edits) == 0 {
			continue
		}
		sort.SliceStable(edits, func(i, j int) bool { return edits[i].Line < edits[j].Line })
		fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", f, f)
		offset := 0
		seen := map[int]bool{}
		for _, e := range edits {
			text := strings.Split(strings.TrimSuffix(e.Text, "\n"), "\n")
			if strings.HasSuffix(e.Text, "\n") {
				text = append(text, "")
			}
			if e.Replace {
				if seen[e.Line] {
					continue
				}
				seen[e.Line] = true
				fmt.Fprintf(&b, "@@ -%d,1 +%d,%d @@\n-%s\n", e.Line, e.Line+offset, len(text), r.Sources[f].Lines[e.Line-1])
				for _, t := range text {
					fmt.Fprintf(&b, "+%s\n", t)
				}
				offset += len(text) - 1
				continue
			}
			fmt.Fprintf(&b, "@@ -%d,0 +%d,%d @@\n", e.Line-1, e.Line+offset, len(text))
			for _, t := range text {
				fmt.Fprintf(&b, "+%s\n", t)
			}
			offset += len(text)
		}
	}
	return b.String()
}
