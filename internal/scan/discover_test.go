package scan

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const td = "../../testdata/"

func TestEveryFixtureScansAndRenders(t *testing.T) {
	entries, err := os.ReadDir(td)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Run(e.Name(), func(t *testing.T) {
			srcs, err := Discover(td+e.Name(), "auto")
			if err != nil {
				t.Fatalf("discover: %v", err)
			}
			res := Run(srcs)
			for _, patch := range []bool{false, true} {
				var v map[string]any
				if err := json.Unmarshal([]byte(res.JSON(patch)), &v); err != nil {
					t.Fatalf("json (patch=%v): %v", patch, err)
				}
				if md := res.Markdown(patch); md == "" {
					t.Fatalf("empty markdown (patch=%v)", patch)
				}
			}
			if strings.Contains(e.Name(), "hardened") && len(res.Findings) != 0 {
				t.Fatalf("hardened fixture has findings: %+v", res.Findings)
			}
		})
	}
}

func TestDiscoverDirectoryFiltersByCI(t *testing.T) {
	root := t.TempDir()
	wf := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o755); err != nil {
		t.Fatal(err)
	}
	copyFixture := func(from, to string) {
		b, err := os.ReadFile(td + from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	copyFixture("no-perms.yml", filepath.Join(wf, "ci.yml"))
	copyFixture("hardened.yml", filepath.Join(wf, "release.yaml"))
	copyFixture("gitlab-shared.yml", filepath.Join(root, ".gitlab-ci.yml"))
	copyFixture("azure-inject.yml", filepath.Join(root, "azure-pipelines.yml"))
	copyFixture("Jenkinsfile-inject", filepath.Join(root, "Jenkinsfile"))
	srcs, err := Discover(root, "auto")
	if err != nil || len(srcs) != 5 {
		t.Fatalf("auto: %d sources, err %v", len(srcs), err)
	}
	for ci, want := range map[string]int{"github": 2, "gitlab": 1, "azure": 1, "jenkins": 1} {
		srcs, err := Discover(root, ci)
		if err != nil || len(srcs) != want {
			t.Fatalf("%s: %d sources, err %v", ci, len(srcs), err)
		}
		for _, s := range srcs {
			if s.CI != ci {
				t.Fatalf("%s: got source of kind %s", ci, s.CI)
			}
		}
	}
}

func TestDiscoverInputErrors(t *testing.T) {
	var ie *InputError
	empty := t.TempDir()
	if _, err := Discover(empty, "auto"); !errors.As(err, &ie) || !strings.Contains(err.Error(), "no CI files found") {
		t.Fatalf("empty dir: %v", err)
	}
	if _, err := Discover(filepath.Join(empty, "absent.yml"), "auto"); !errors.As(err, &ie) || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := Discover(empty, "circle"); !errors.As(err, &ie) || !strings.Contains(err.Error(), "unknown --ci value") {
		t.Fatalf("bad ci: %v", err)
	}
	bin := filepath.Join(empty, "bin.yml")
	if err := os.WriteFile(bin, []byte{0xff, 0xfe, 0x00}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Discover(bin, "auto"); !errors.As(err, &ie) || !strings.Contains(err.Error(), "not a UTF-8 text file") {
		t.Fatalf("binary file: %v", err)
	}
}

func TestValidCI(t *testing.T) {
	for ci, want := range map[string]bool{"auto": true, "github": true, "gitlab": true, "azure": true, "jenkins": true, "circle": false} {
		if got := ValidCI(ci); got != want {
			t.Fatalf("ValidCI(%q) = %v, want %v", ci, got, want)
		}
	}
}
