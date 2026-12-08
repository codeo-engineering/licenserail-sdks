package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The Stripe connector commands send the right requests; the key goes only in the connect body and needs consent.
func TestConnectorStripeCommands(t *testing.T) {
	var requests []string
	var bodies []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		var b map[string]interface{}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &b)
		bodies = append(bodies, b)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v2/products":
			_, _ = w.Write([]byte(`{"data":[{"id":"prod_1","code":"app"}]}`))
		case r.Method == "GET" && r.URL.Path == "/api/v2/connectors/stripe":
			_, _ = w.Write([]byte(`{"object":"stripe_connector","connected":false,"consentText":"I agree.","requiredPermissions":["Checkout Sessions: Read"]}`))
		default:
			_, _ = w.Write([]byte(`{"object":"stripe_connector","connected":true}`))
		}
	}))
	defer srv.Close()
	stdinIsTerminal = func() bool { return false }
	t.Setenv("STRIPE_API_KEY", "")
	runCmd := func(args ...string) error {
		cmd, a := command(args)
		c := &client{cfg: &config{APIURL: srv.URL, Token: "x", TokenIsKey: true}, json: true}
		return run(c, cmd, a)
	}

	// No terminal and no --yes: refused before the key is read or sent.
	if err := runCmd("connector", "stripe", "connect", "--api-key", "rk_test_1", "--yes"); err == nil || !strings.Contains(err.Error(), "--consent") {
		t.Fatalf("want a consent error, got %v", err)
	}
	if err := runCmd("connector", "stripe", "connect", "--api-key", "rk_test_1", "--consent"); err != nil {
		t.Fatal(err)
	}
	last := bodies[len(bodies)-1]
	if last["apiKey"] != "rk_test_1" || last["consent"] != true {
		t.Fatalf("connect body: %v", last)
	}
	if err := runCmd("connector", "stripe", "map", "price_9", "--product", "app", "--seats", "0", "--feature", "pro", "--duration", "1y"); err != nil {
		t.Fatal(err)
	}
	last = bodies[len(bodies)-1]
	if last["productId"] != "prod_1" || last["seatsPerUnit"] != float64(0) || last["duration"] != "1y" {
		t.Fatalf("map body: %v", last)
	}
	if err := runCmd("connector", "stripe", "settings", "--refund-action", "bogus"); err == nil {
		t.Fatal("bad refund action accepted")
	}
	if err := runCmd("connector", "stripe", "settings", "--email-key", "false", "--refund-action", "revoke"); err != nil {
		t.Fatal(err)
	}
	if err := runCmd("connector", "stripe", "events", "--status", "failed", "--limit", "5"); err != nil {
		t.Fatal(err)
	}
	if err := runCmd("connector", "stripe", "retry", "sce_7"); err != nil {
		t.Fatal(err)
	}
	want := []string{"PUT /api/v2/connectors/stripe/prices/price_9", "PUT /api/v2/connectors/stripe/settings",
		"GET /api/v2/connectors/stripe/events?limit=5&status=failed", "POST /api/v2/connectors/stripe/events/sce_7/retry"}
	joined := strings.Join(requests, "\n")
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Errorf("missing request %q in\n%s", w, joined)
		}
	}
}
