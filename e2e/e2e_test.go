package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ach")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "ach.exe")
	cmd := exec.Command("go", "build", "-o", bin, "../cmd/agent-ci-hardening")
	if out, err := cmd.CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func run(args ...string) (string, string, int) {
	cmd := exec.Command(bin, args...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return so.String(), se.String(), code
}

const td = "../testdata/"

type doc struct {
	Findings []struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Line     int    `json:"line"`
	} `json:"findings"`
	Patch *string `json:"patch"`
}

func scan(t *testing.T, args ...string) (doc, int) {
	t.Helper()
	so, _, code := run(append([]string{"scan"}, append(args, "--format", "json")...)...)
	var d doc
	if err := json.Unmarshal([]byte(so), &d); err != nil {
		t.Fatalf("%v: bad json: %v", args, err)
	}
	return d, code
}

func TestRulesPerFixture(t *testing.T) {
	want := map[string][]string{
		"no-perms.yml":         {"SK006-R01"},
		"write-all.yml":        {"SK006-R01"},
		"tag-pinned.yml":       {"SK006-R02"},
		"prt-checkout.yml":     {"SK006-R03"},
		"inject-title.yml":     {"SK006-R04"},
		"agent-secret.yml":     {"SK006-R05"},
		"agent-yolo.yml":       {"SK006-R06"},
		"gitlab-shared.yml":    {"SK006-R07"},
		"gitlab-inject.yml":    {"SK006-R04"},
		"azure-inject.yml":     {"SK006-R04"},
		"Jenkinsfile-inject":   {"SK006-R02", "SK006-R04"},
		"hardened.yml":         {},
		"prt-safe.yml":         {},
		"env-safe.yml":         {},
		"agent-clean.yml":      {},
		"gitlab-hardened.yml":  {},
		"azure-hardened.yml":   {},
		"Jenkinsfile-hardened": {},
	}
	for f, rules := range want {
		d, code := scan(t, td+f)
		got := map[string]bool{}
		for _, x := range d.Findings {
			got[x.ID] = true
		}
		if len(got) != len(rules) {
			t.Errorf("%s: got %v, want %v", f, got, rules)
		}
		for _, r := range rules {
			if !got[r] {
				t.Errorf("%s: missing %s", f, r)
			}
		}
		if (len(rules) == 0) != (code == 0) {
			t.Errorf("%s: exit %d with %d rules", f, code, len(rules))
		}
	}
}

func TestR03IsCritical(t *testing.T) {
	d, _ := scan(t, td+"prt-checkout.yml")
	if len(d.Findings) != 1 || d.Findings[0].Severity != "critical" {
		t.Errorf("findings: %+v", d.Findings)
	}
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"scan", td + "hardened.yml"}, 0},
		{[]string{"scan", td + "no-perms.yml"}, 1},
		{[]string{"scan", td + "no-perms.yml", "--format", "md"}, 1},
		{[]string{"scan", td + "nope.yml"}, 2},
		{[]string{"scan"}, 2},
		{[]string{"scan", td + "hardened.yml", "--format", "xml"}, 2},
		{[]string{"scan", td + "hardened.yml", "--ci", "circle"}, 2},
		{[]string{"scan", td + "hardened.yml", "--bogus"}, 2},
		{[]string{"scan", td + "hardened.yml", "--ci"}, 2},
		{[]string{"scan", td + "a.yml", td + "b.yml"}, 2},
		{[]string{"frobnicate"}, 2},
		{[]string{}, 2},
		{[]string{"--version"}, 0},
		{[]string{"--help"}, 0},
	}
	for _, c := range cases {
		if _, _, code := run(c.args...); code != c.code {
			t.Errorf("%v: exit %d, want %d", c.args, code, c.code)
		}
	}
}

func TestDirectoryScan(t *testing.T) {
	root := t.TempDir()
	wf := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o755); err != nil {
		t.Fatal(err)
	}
	cp := func(from, to string) {
		b, err := os.ReadFile(td + from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cp("no-perms.yml", filepath.Join(wf, "ci.yml"))
	cp("gitlab-shared.yml", filepath.Join(root, ".gitlab-ci.yml"))
	cp("Jenkinsfile-inject", filepath.Join(root, "Jenkinsfile"))
	d, code := scan(t, root)
	if code != 1 || len(d.Findings) != 5 {
		t.Errorf("auto: exit %d, %d findings", code, len(d.Findings))
	}
	d, _ = scan(t, root, "--ci", "gitlab")
	for _, f := range d.Findings {
		if f.ID != "SK006-R07" {
			t.Errorf("--ci gitlab leaked %s", f.ID)
		}
	}
	d, _ = scan(t, root, "--ci", "github")
	if len(d.Findings) != 1 || d.Findings[0].ID != "SK006-R01" {
		t.Errorf("--ci github: %+v", d.Findings)
	}
	if _, _, code := run("scan", root, "--ci", "azure"); code != 2 {
		t.Errorf("no azure file: exit %d, want 2", code)
	}
}

func TestPatch(t *testing.T) {
	d, _ := scan(t, td+"no-perms.yml", "--patch")
	if d.Patch == nil || !strings.Contains(*d.Patch, "+permissions:\n+  contents: read") || !strings.Contains(*d.Patch, "@@ -3,0 +4,3 @@") {
		t.Errorf("patch: %v", d.Patch)
	}
	so, _, _ := run("scan", td+"no-perms.yml", "--patch")
	if !strings.Contains(so, "```diff") {
		t.Error("markdown patch block missing")
	}
	d, _ = scan(t, td+"prt-checkout.yml", "--patch")
	if d.Patch == nil || *d.Patch != "" {
		t.Errorf("R03 has no mechanical patch: %v", d.Patch)
	}
}

func TestNoSecretValuesInOutput(t *testing.T) {
	so, _, _ := run("scan", td+"agent-secret.yml", "--format", "json")
	if strings.Contains(so, "EXAMPLE") || !strings.Contains(so, "ghp_****") {
		t.Errorf("literal secret not masked:\n%s", so)
	}
}

func TestDeterministic(t *testing.T) {
	for _, f := range []string{"inject-title.yml", "agent-secret.yml", "gitlab-shared.yml"} {
		for _, args := range [][]string{{"scan", td + f}, {"scan", td + f, "--format", "json", "--patch"}} {
			a, _, _ := run(args...)
			b, _, _ := run(args...)
			if a != b {
				t.Errorf("%v not deterministic", args)
			}
		}
	}
}

func TestVersion(t *testing.T) {
	so, _, _ := run("--version")
	if strings.TrimSpace(so) != "agent-ci-hardening 1.0.0" {
		t.Errorf("version: %q", so)
	}
}
