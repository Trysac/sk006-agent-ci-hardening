package main

import (
	"bytes"
	"strings"
	"testing"
)

const td = "../../testdata/"

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		code int
		out  string
		err  string
	}{
		{[]string{"scan", td + "hardened.yml"}, 0, "", ""},
		{[]string{"scan", td + "no-perms.yml"}, 1, "", ""},
		{[]string{"scan", td + "no-perms.yml", "--format", "json", "--patch"}, 1, "{", ""},
		{[]string{"scan", td + "gitlab-shared.yml", "--ci", "gitlab"}, 1, "", ""},
		{[]string{"scan", td + "nope.yml"}, 2, "", "cannot read"},
		{[]string{"scan"}, 2, "", "scan needs a path"},
		{[]string{"scan", td + "hardened.yml", "--format", "xml"}, 2, "", "unknown --format value xml"},
		{[]string{"scan", td + "hardened.yml", "--ci", "circle"}, 2, "", "unknown --ci value circle"},
		{[]string{"scan", td + "hardened.yml", "--bogus"}, 2, "", "unknown flag --bogus"},
		{[]string{"scan", td + "hardened.yml", "--ci"}, 2, "", "--ci needs a value"},
		{[]string{"scan", td + "a.yml", td + "b.yml"}, 2, "", "only one path is accepted"},
		{[]string{"frobnicate"}, 2, "", "unknown command frobnicate"},
		{[]string{}, 2, "", "Exit codes:"},
		{[]string{"--version"}, 0, "agent-ci-hardening ", ""},
		{[]string{"--help"}, 0, "Exit codes:", ""},
		{[]string{"help"}, 0, "Exit codes:", ""},
	}
	for _, c := range cases {
		var so, se bytes.Buffer
		code := run(c.args, &so, &se)
		if code != c.code {
			t.Errorf("%v: exit %d want %d (stderr %q)", c.args, code, c.code, se.String())
		}
		if !strings.Contains(so.String(), c.out) || !strings.Contains(se.String(), c.err) {
			t.Errorf("%v: stdout %q / stderr %q, want %q / %q", c.args, so.String(), se.String(), c.out, c.err)
		}
	}
}
