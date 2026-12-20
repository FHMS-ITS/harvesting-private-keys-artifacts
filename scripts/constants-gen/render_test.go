package main

import (
	"strings"
	"testing"
)

func TestRenderEnumTable(t *testing.T) {
	e := enumModel{
		Name: "Algo",
		Values: []valueModel{
			{Name: "ALGO_UNSPECIFIED", Number: 0},
			{Name: "ALGO_ECDSA", Number: 1},
			{Name: "ALGO_EDDSA", Number: 3},
		},
	}

	got := renderEnum(e)

	for _, want := range []string{
		"## Algo",
		"| Constant | Value |\n|---|---|\n",
		"| `ALGO_UNSPECIFIED` | 0 |\n",
		"| `ALGO_ECDSA` | 1 |\n",
		"| `ALGO_EDDSA` | 3 |\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("renderEnum() missing %q\n--- got ---\n%s", want, got)
		}
	}
}

func TestRenderDocumentHeaderAndSeeAlso(t *testing.T) {
	doc := render([]enumModel{{Name: "Algo", Values: []valueModel{{Name: "ALGO_ECDSA", Number: 1}}}})

	for _, want := range []string{
		"<!-- GENERATED",
		"DO NOT EDIT",
		"# Constants",
		"schemas/biased_nonces/v1/types.proto",
		"## Algo",
		"## See also",
		"MATH.md",
		"CONTEXT.md",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("render() missing %q", want)
		}
	}
}
