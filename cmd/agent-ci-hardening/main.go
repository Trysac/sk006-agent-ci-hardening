// Command agent-ci-hardening scans CI configuration for agent related risks.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Trysac/sk006-agent-ci-hardening/internal/scan"
)

const usage = `agent-ci-hardening scan <path> [--ci github|gitlab|azure|jenkins|auto] [--format json|md] [--patch]

Scans .github/workflows/*.yml, .gitlab-ci.yml, azure-pipelines.yml and Jenkinsfile
under <path>, or a single file. Reads files only. No network.

Exit codes: 0 no findings, 1 findings, 2 usage or input error.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func fail(stderr io.Writer, msg string) int {
	fmt.Fprintln(stderr, "error: "+msg)
	return 2
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "--version":
		fmt.Fprintln(stdout, "agent-ci-hardening "+scan.Version)
		return 0
	case "--help", "-h", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "scan":
	default:
		return fail(stderr, "unknown command "+args[0])
	}
	var path string
	ci, format, patch := "auto", "md", false
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; a {
		case "--ci", "--format":
			if i+1 >= len(rest) {
				return fail(stderr, a+" needs a value")
			}
			i++
			if a == "--ci" {
				ci = rest[i]
			} else {
				format = rest[i]
			}
		case "--patch":
			patch = true
		default:
			if len(a) > 1 && a[0] == '-' {
				return fail(stderr, "unknown flag "+a)
			}
			if path != "" {
				return fail(stderr, "only one path is accepted")
			}
			path = a
		}
	}
	if path == "" {
		return fail(stderr, "scan needs a path")
	}
	if format != "json" && format != "md" {
		return fail(stderr, "unknown --format value "+format)
	}
	srcs, err := scan.Discover(path, ci)
	if err != nil {
		var ie *scan.InputError
		if errors.As(err, &ie) {
			return fail(stderr, ie.Msg)
		}
		return fail(stderr, err.Error())
	}
	res := scan.Run(srcs)
	if format == "json" {
		fmt.Fprint(stdout, res.JSON(patch))
	} else {
		fmt.Fprint(stdout, res.Markdown(patch))
	}
	if len(res.Findings) > 0 {
		return 1
	}
	return 0
}
