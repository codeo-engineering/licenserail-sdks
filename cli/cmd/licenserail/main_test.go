package main

import (
	"slices"
	"testing"
)

// Found by vendor agents on 2026-12-04: the docs show `licenserail --json ...`, which failed with "unknown command: --json".
func TestGlobalFlagsBeforeOrAfterTheCommand(t *testing.T) {
	for _, raw := range [][]string{
		{"--json", "products", "list"},
		{"products", "--json", "list"},
		{"products", "list", "--json"},
	} {
		cmd, a := command(raw)
		if cmd != "products" || !slices.Equal(a.pos, []string{"list"}) || !a.bools["json"] {
			t.Errorf("%v: got cmd=%q pos=%v json=%v", raw, cmd, a.pos, a.bools["json"])
		}
	}

	cmd, a := command([]string{"--approval", "apr_1", "licenses", "delete", "lic_1"})
	if cmd != "licenses" || a.get("approval") != "apr_1" || !slices.Equal(a.pos, []string{"delete", "lic_1"}) {
		t.Errorf("value flag before the command: got cmd=%q approval=%q pos=%v", cmd, a.get("approval"), a.pos)
	}
}

// `login --help` used to start a real sign-in; --help must be recognised wherever it is.
func TestHelpIsAFlagAnywhere(t *testing.T) {
	cmd, a := command([]string{"login", "--help"})
	if cmd != "login" || !a.bools["help"] || len(a.pos) != 0 {
		t.Errorf("got cmd=%q help=%v pos=%v", cmd, a.bools["help"], a.pos)
	}
	if cmd, _ := command(nil); cmd != "" {
		t.Errorf("no arguments: got cmd=%q", cmd)
	}
}
