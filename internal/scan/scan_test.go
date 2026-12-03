package scan

import (
	"strings"
	"testing"
)

const sha = "11bd71901bbe5b1630ceea73d27597364c9af683"

func gh(body string) *Source {
	return &Source{Path: "w.yml", CI: "github", Lines: strings.Split(strings.TrimSuffix(body, "\n"), "\n")}
}

func ids(s *Source) map[string]int {
	out := map[string]int{}
	f, _ := ScanSource(s)
	for _, x := range f {
		out[x.ID]++
	}
	return out
}

const okHead = "name: ci\non:\n  push:\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: x\n    steps:\n"

func TestR01(t *testing.T) {
	if ids(gh("name: ci\non:\n  push:\njobs:\n  b:\n    runs-on: x\n"))["SK006-R01"] != 1 {
		t.Error("missing permissions must trigger R01")
	}
	if ids(gh("name: ci\npermissions: write-all\njobs:\n  b:\n    runs-on: x\n"))["SK006-R01"] != 1 {
		t.Error("write-all must trigger R01")
	}
	if ids(gh(okHead + "      - run: x\n"))["SK006-R01"] != 0 {
		t.Error("top-level permissions must not trigger R01")
	}
	if ids(gh("name: ci\njobs:\n  b:\n    permissions:\n      contents: read\n    runs-on: x\n"))["SK006-R01"] != 0 {
		t.Error("job-level permissions must not trigger R01")
	}
}

func TestR02(t *testing.T) {
	for _, v := range []string{"actions/checkout@v4", "actions/checkout@main", "actions/checkout"} {
		if ids(gh(okHead + "      - uses: " + v + "\n"))["SK006-R02"] != 1 {
			t.Errorf("%s must trigger R02", v)
		}
	}
	for _, v := range []string{"actions/checkout@" + sha + " # v4", "./local/action", "docker://alpine:3"} {
		if ids(gh(okHead + "      - uses: " + v + "\n"))["SK006-R02"] != 0 {
			t.Errorf("%s must not trigger R02", v)
		}
	}
	if ids(gh(okHead + "      # - uses: actions/checkout@v4\n      - run: x\n"))["SK006-R02"] != 0 {
		t.Error("comments must be ignored")
	}
}

func TestR03(t *testing.T) {
	prt := "name: l\non:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@" + sha + "\n        with:\n"
	if ids(gh(prt + "          ref: ${{ github.event.pull_request.head.sha }}\n"))["SK006-R03"] != 1 {
		t.Error("head checkout under pull_request_target must trigger R03")
	}
	if ids(gh(prt + "          fetch-depth: 1\n"))["SK006-R03"] != 0 {
		t.Error("checkout of the base must not trigger R03")
	}
	pr := strings.Replace(prt, "pull_request_target", "pull_request", 1)
	if ids(gh(pr + "          ref: ${{ github.event.pull_request.head.sha }}\n"))["SK006-R03"] != 0 {
		t.Error("plain pull_request must not trigger R03")
	}
	f, _ := ScanSource(gh(prt + "          ref: ${{ github.head_ref }}\n"))
	if len(f) == 0 || f[0].Severity != "critical" {
		t.Error("R03 must be critical")
	}
}

func TestR04(t *testing.T) {
	if ids(gh(okHead + "      - run: echo ${{ github.event.issue.title }}\n"))["SK006-R04"] != 1 {
		t.Error("inline expression must trigger R04")
	}
	if ids(gh(okHead + "      - run: |\n          echo hi\n          echo ${{ github.event.comment.body }}\n"))["SK006-R04"] != 1 {
		t.Error("block expression must trigger R04")
	}
	if ids(gh(okHead + "      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo \"$T\"\n"))["SK006-R04"] != 0 {
		t.Error("env indirection must not trigger R04")
	}
	if ids(gh(okHead + "      - run: |\n          echo hi\n        env:\n          T: ${{ github.event.issue.title }}\n"))["SK006-R04"] != 0 {
		t.Error("env after a block must not trigger R04")
	}
}

func TestR05(t *testing.T) {
	step := okHead + "      - name: a\n        env:\n          K: ${{ secrets.DEPLOY_KEY }}\n        run: claude -p hi\n"
	if ids(gh(step))["SK006-R05"] != 1 {
		t.Error("foreign secret in an agent step must trigger R05")
	}
	ok := strings.Replace(step, "DEPLOY_KEY", "ANTHROPIC_API_KEY", 1)
	if ids(gh(ok))["SK006-R05"] != 0 {
		t.Error("the model key is allowed")
	}
	plain := strings.Replace(step, "claude -p hi", "make deploy", 1)
	if ids(gh(plain))["SK006-R05"] != 0 {
		t.Error("a non-agent step may use secrets")
	}
	lit := okHead + "      - run: claude -p hi\n        env:\n          X: ghp_EXAMPLE00000000\n"
	f, _ := ScanSource(gh(lit))
	var msg string
	for _, x := range f {
		if x.ID == "SK006-R05" {
			msg = x.Message
		}
	}
	if !strings.Contains(msg, "ghp_****") || strings.Contains(msg, "EXAMPLE") {
		t.Errorf("literal must be masked: %q", msg)
	}
}

func TestR06(t *testing.T) {
	for _, flag := range []string{"--dangerously-skip-permissions", "--yolo", "--dangerously-bypass-approvals-and-sandbox"} {
		if ids(gh(okHead + "      - run: agent run " + flag + "\n"))["SK006-R06"] != 1 {
			t.Errorf("%s must trigger R06", flag)
		}
	}
	if ids(gh(okHead + "      - run: claude -p hi --allowedTools Read\n"))["SK006-R06"] != 0 {
		t.Error("restricted tools must not trigger R06")
	}
	j := &Source{Path: "Jenkinsfile", CI: "jenkins", Lines: []string{"sh 'claude --yolo'"}}
	if ids(j)["SK006-R06"] != 1 {
		t.Error("R06 applies to every CI system")
	}
}

func TestR07(t *testing.T) {
	g := func(body string) *Source {
		return &Source{Path: "g.yml", CI: "gitlab", Lines: strings.Split(body, "\n")}
	}
	if ids(g("job:\n  script:\n    - make"))["SK006-R07"] != 1 {
		t.Error("no tags must trigger R07")
	}
	if ids(g("job:\n  tags:\n    - ded\n  script:\n    - make"))["SK006-R07"] != 0 {
		t.Error("tags must clear R07")
	}
	if ids(g("job:\n  tags: [a]\n  script:\n    - run $API_TOKEN"))["SK006-R07"] != 1 {
		t.Error("secret without protection must trigger R07")
	}
	if ids(g("job:\n  tags: [a]\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"true\"\n  script:\n    - run $API_TOKEN"))["SK006-R07"] != 0 {
		t.Error("protected gate must clear R07")
	}
}

func TestAzureAndJenkins(t *testing.T) {
	az := &Source{Path: "azure-pipelines.yml", CI: "azure", Lines: []string{"steps:", "  - script: echo $(Build.SourceBranchName)"}}
	if ids(az)["SK006-R04"] != 1 {
		t.Error("azure injection")
	}
	jk := &Source{Path: "Jenkinsfile", CI: "jenkins", Lines: []string{`sh """`, `  echo ${env.CHANGE_TITLE}`, `"""`}}
	if ids(jk)["SK006-R04"] != 1 {
		t.Error("jenkins block injection")
	}
	jk2 := &Source{Path: "Jenkinsfile", CI: "jenkins", Lines: []string{`sh 'echo ${env.CHANGE_TITLE}'`}}
	if ids(jk2)["SK006-R04"] != 0 {
		t.Error("single quoted sh is safe")
	}
}

func TestPatchKeepsFileValid(t *testing.T) {
	src := gh("name: ci\non:\n  push:\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - run: claude -p hi --dangerously-skip-permissions\n")
	f, e := ScanSource(src)
	if len(f) != 3 || len(e) != 3 {
		t.Fatalf("findings %d edits %d", len(f), len(e))
	}
	out := Apply(src, e)
	text := strings.Join(out, "\n")
	if strings.Contains(text, "\t") || !strings.Contains(text, "\npermissions:\n  contents: read\n\njobs:") {
		t.Errorf("bad patched file:\n%s", text)
	}
	if strings.Contains(text, "dangerously") {
		t.Error("flag not removed")
	}
	again := &Source{Path: "w.yml", CI: "github", Lines: out}
	got := ids(again)
	if got["SK006-R01"] != 0 || got["SK006-R06"] != 0 {
		t.Errorf("patch must clear R01 and R06, got %v", got)
	}
	wa := gh("name: ci\npermissions: write-all\njobs:\n  b:\n    runs-on: x\n")
	_, we := ScanSource(wa)
	if o := Apply(wa, we); strings.Join(o, "\n") != "name: ci\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: x" {
		t.Errorf("write-all patch: %q", o)
	}
}

func TestMask(t *testing.T) {
	if Mask("ghp_EXAMPLE") != "ghp_****" || Mask("ab") != "****" {
		t.Error("mask")
	}
}

func TestDiscoverErrors(t *testing.T) {
	if _, err := Discover("nope-not-here", "auto"); err == nil {
		t.Error("missing path must fail")
	}
	if _, err := Discover(t.TempDir(), "auto"); err == nil {
		t.Error("empty dir must fail")
	}
	if _, err := Discover(".", "bogus"); err == nil {
		t.Error("bad --ci must fail")
	}
}
