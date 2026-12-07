package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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

// A restricted key without scopes used to be sent as "scopes": null, which the server treats as full access.
func TestRestrictedKeyNeedsAScope(t *testing.T) {
	c := &client{cfg: &config{APIURL: "http://127.0.0.1:9", Token: "x"}}
	cmd, a := command([]string{"keys", "create", "--name", "ci", "--restricted"})
	if err := run(c, cmd, a); err == nil || !strings.Contains(err.Error(), "--scope") {
		t.Fatalf("expected a refusal naming --scope, got %v", err)
	}
}

// --seats 0 means unlimited activations, so a bad or missing number must never become 0 or vanish (26007-202, -205).
func TestWholeNumberFlags(t *testing.T) {
	for _, c := range []struct {
		raw    []string
		n      int
		ok     bool
		errSub string
	}{
		{[]string{"licenses", "update", "lic_1", "--seats", "3"}, 3, true, ""},
		{[]string{"licenses", "update", "lic_1", "--seats", "0"}, 0, true, ""},
		{[]string{"licenses", "update", "lic_1", "--seats=5"}, 5, true, ""},
		{[]string{"licenses", "update", "lic_1"}, 0, false, ""},
		{[]string{"licenses", "update", "lic_1", "--seats", "abc"}, 0, false, "whole number"},
		{[]string{"licenses", "update", "lic_1", "--seats", "1x"}, 0, false, "whole number"},
		{[]string{"licenses", "update", "lic_1", "--seats="}, 0, false, "needs a whole number"},
		{[]string{"licenses", "update", "lic_1", "--seats"}, 0, false, "needs a whole number"},
		{[]string{"licenses", "update", "lic_1", "--seats", "--json"}, 0, false, "needs a whole number"},
	} {
		_, a := command(c.raw)
		n, ok, err := parseIntFlag(a, "seats")
		if c.errSub != "" {
			if err == nil || !strings.Contains(err.Error(), c.errSub) {
				t.Errorf("%v: expected error containing %q, got n=%d ok=%v err=%v", c.raw, c.errSub, n, ok, err)
			}
			continue
		}
		if err != nil || n != c.n || ok != c.ok {
			t.Errorf("%v: got n=%d ok=%v err=%v, want n=%d ok=%v", c.raw, n, ok, err, c.n, c.ok)
		}
	}
}

func TestUnknownFlagsAreRefused(t *testing.T) {
	if _, a := command([]string{"products", "create", "--trial-day", "7"}); unknownFlag(a) != "trial-day" {
		t.Errorf("typo not caught")
	}
	if _, a := command([]string{"products", "create", "--trial-days", "7", "--json"}); unknownFlag(a) != "" {
		t.Errorf("known flags refused: %q", unknownFlag(a))
	}
}

// Sign-in errors are ProblemDetails and throttled answers can be empty: neither may end up as a bare "HTTP 4xx".
func TestErrorMessagesFromEveryBodyShape(t *testing.T) {
	cases := []struct {
		e    apiError
		want string
	}{
		{apiError{401, map[string]interface{}{"title": "Unauthorized", "detail": "The code is wrong or has expired. Request a new one."}, ""}, "The code is wrong"},
		{apiError{429, map[string]interface{}{}, "300"}, "try again in 300 seconds"},
		{apiError{409, map[string]interface{}{"code": "license_in_use", "message": "In use."}, ""}, "In use. (license_in_use)"},
		{apiError{404, map[string]interface{}{"error": map[string]interface{}{"code": "not_found", "message": "Nope."}}, ""}, "Nope. (not_found)"},
	}
	for _, tc := range cases {
		if got := tc.e.Error(); !strings.Contains(got, tc.want) {
			t.Errorf("got %q, want it to contain %q", got, tc.want)
		}
	}
}

// Agents rerun commands after a timeout: with --idempotency-key the rerun sends the same key, so the server replays the write.
func TestIdempotencyKeyIsReusedAcrossRuns(t *testing.T) {
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cus_1","name":"Buyer"}`))
	}))
	defer srv.Close()
	for i := 0; i < 2; i++ {
		cmd, a := command([]string{"customers", "create", "--name", "Buyer", "--idempotency-key", "job-42"})
		c := &client{cfg: &config{APIURL: srv.URL, Token: "x", TokenIsKey: true}, idempotency: a.get("idempotency-key")}
		if err := run(c, cmd, a); err != nil {
			t.Fatal(err)
		}
	}
	if len(keys) != 2 || keys[0] != "job-42" || keys[1] != "job-42" {
		t.Fatalf("keys sent: %v", keys)
	}
}
