package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeImports is /api/v2/imports with one job that is a dry run until confirmed, then runs and completes.
type fakeImports struct {
	mu         sync.Mutex
	created    map[string]interface{}
	confirmed  map[string]interface{}
	reads      int
	confirmErr string // "approval_required" makes confirm answer 409
	requests   []string
}

func (f *fakeImports) server(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		job := map[string]interface{}{"object": "import", "id": "imp_1", "source": "lemonsqueezy", "mode": "dry_run", "livemode": false, "keyStored": true}
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v2/imports":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Error("create sent without an Idempotency-Key")
			}
			_ = json.Unmarshal(body, &f.created)
			job["status"] = "dry_run_pending"
		case r.Method == "GET" && r.URL.Path == "/api/v2/imports/imp_1":
			f.reads++
			switch {
			case f.confirmed == nil && f.reads == 1:
				job["status"] = "dry_run_pending"
				job["progress"] = map[string]interface{}{"phase": "keys", "keysDone": 50, "keysTotal": 100}
			case f.confirmed == nil:
				job["status"] = "dry_run_ready"
				job["report"] = map[string]interface{}{
					"sourceTestMode": true, "keys": map[string]interface{}{"total": 100, "new": 98, "collisions": 2, "byStatus": map[string]interface{}{"active": 100}},
					"variants": []interface{}{map[string]interface{}{"key": "100", "productName": "App", "variantName": "Pro", "keys": 100, "action": "create", "code": "app-pro", "name": "App Pro"}},
				}
			case f.reads < 4:
				job["mode"], job["status"] = "import", "running"
				job["progress"] = map[string]interface{}{"phase": "instances", "keysDone": 100, "keysTotal": 100, "instancesDone": 3, "instancesTotal": 9}
			default:
				job["mode"], job["status"], job["keyStored"] = "import", "completed", false
				job["report"] = map[string]interface{}{"keys": map[string]interface{}{"total": 100, "created": 98}}
			}
		case r.Method == "POST" && r.URL.Path == "/api/v2/imports/imp_1/confirm":
			if f.confirmErr != "" && r.Header.Get("Approval-Id") == "" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"type":"approval","code":"approval_required","message":"A person must approve this.","approvalId":"apr_9","approvalUrl":"https://app.example/approvals/apr_9"}}`))
				return
			}
			_ = json.Unmarshal(body, &f.confirmed)
			job["mode"], job["status"] = "import", "import_pending"
		case r.Method == "GET" && r.URL.Path == "/api/v2/products":
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"prod_77","code":"my-app"}],"hasMore":false}`))
			return
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"resource_missing","message":"No such thing."}}`))
			return
		}
		out, _ := json.Marshal(job)
		_, _ = w.Write(out)
	}))
}

// capture runs f with stdout and stderr redirected and returns what it printed.
func capture(t *testing.T, f func() error) (string, error) {
	t.Helper()
	r, w, _ := os.Pipe()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	err := f()
	w.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	return <-done, err
}

func runImport(t *testing.T, url string, raw ...string) (string, error) {
	t.Helper()
	cmd, a := command(raw)
	if f := unknownFlag(a); f != "" {
		t.Fatalf("unknown flag --%s", f)
	}
	c := &client{cfg: &config{APIURL: url, Token: "lr_test_x", TokenIsKey: true}, json: a.bools["json"], approval: a.get("approval")}
	return capture(t, func() error { return run(c, cmd, a) })
}

func fastPolling(t *testing.T) {
	old, oldTerm := pollInterval, stdinIsTerminal
	pollInterval = time.Millisecond
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { pollInterval, stdinIsTerminal = old, oldTerm })
}

const lsKey = "ls_secret_key_that_must_never_be_printed"

func TestImportDryRunByDefaultShowsTheReportAndImportsNothing(t *testing.T) {
	fastPolling(t)
	f := &fakeImports{}
	srv := f.server(t)
	defer srv.Close()
	t.Setenv("LEMONSQUEEZY_API_KEY", lsKey)

	out, err := runImport(t, srv.URL, "import", "lemonsqueezy")
	if err != nil {
		t.Fatal(err)
	}
	if f.created["apiKey"] != lsKey || f.created["mode"] != "dry_run" || f.created["source"] != "lemonsqueezy" {
		t.Fatalf("create body: %v", f.created)
	}
	if f.confirmed != nil {
		t.Fatal("a dry run must not confirm")
	}
	for _, want := range []string{"Keys:", "100", "new product App Pro (app-pro)", "Nothing was imported", "import confirm imp_1"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, lsKey) {
		t.Fatal("the Lemon Squeezy key was printed")
	}
}

func TestImportRunConfirmsWithTheMappingAndWaits(t *testing.T) {
	fastPolling(t)
	f := &fakeImports{}
	srv := f.server(t)
	defer srv.Close()
	dir := t.TempDir()
	mapFile := filepath.Join(dir, "map.json")
	_ = os.WriteFile(mapFile, []byte(`{"100":"my-app","101":"prod_1"}`), 0o600)

	out, err := runImport(t, srv.URL, "import", "lemonsqueezy", "--api-key", lsKey, "--run", "--yes", "--map-file", mapFile, "--map", "101=create", "--keep-key")
	if err != nil {
		t.Fatal(err)
	}
	mapping, _ := f.confirmed["mapping"].(map[string]interface{})
	if mapping["100"] != "prod_77" || mapping["101"] != "create" || f.confirmed["keepSourceKey"] != true {
		t.Fatalf("confirm body: %v", f.confirmed)
	}
	if !strings.Contains(out, "completed") || !strings.Contains(out, "import skipped imp_1") {
		t.Errorf("no final state:\n%s", out)
	}
	if strings.Contains(out, lsKey) {
		t.Fatal("the Lemon Squeezy key was printed")
	}
}

func TestImportRunNeedsYesWhenNobodyCanAnswer(t *testing.T) {
	fastPolling(t)
	f := &fakeImports{}
	srv := f.server(t)
	defer srv.Close()
	t.Setenv("LEMONSQUEEZY_API_KEY", lsKey)
	_, err := runImport(t, srv.URL, "import", "lemonsqueezy", "--run", "--json")
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("expected a refusal naming --yes, got %v", err)
	}
	if len(f.requests) != 0 {
		t.Fatalf("nothing should be sent: %v", f.requests)
	}
	if _, err := runImport(t, srv.URL, "import", "lemonsqueezy", "--run", "--dry-run", "--yes"); err == nil {
		t.Fatal("--run with --dry-run accepted")
	}
	if _, err := runImport(t, srv.URL, "import", "lemonsqueezy", "--map", "100=create"); err == nil || !strings.Contains(err.Error(), "--run") {
		t.Fatalf("--map without --run: %v", err)
	}
}

func TestImportWithoutAKeyIsRefusedWhenNobodyCanBeAsked(t *testing.T) {
	fastPolling(t)
	t.Setenv("LEMONSQUEEZY_API_KEY", "")
	_, a := command([]string{"import", "lemonsqueezy"})
	if _, err := lemonSqueezyKey(a); err == nil || !strings.Contains(err.Error(), "LEMONSQUEEZY_API_KEY") {
		t.Fatalf("got %v", err)
	}
	_, a = command([]string{"import", "lemonsqueezy", "--api-key"})
	if _, err := lemonSqueezyKey(a); err == nil {
		t.Fatal("--api-key without a value accepted")
	}
}

// In Live an agent's confirmation needs approval: the hint must repeat `import confirm` with the same body, not start a new dry run.
func TestImportApprovalHintRepeatsTheConfirmation(t *testing.T) {
	fastPolling(t)
	f := &fakeImports{confirmErr: "approval_required"}
	srv := f.server(t)
	defer srv.Close()
	t.Setenv("LEMONSQUEEZY_API_KEY", lsKey)
	_, err := runImport(t, srv.URL, "import", "lemonsqueezy", "--run", "--yes", "--map", "100=create", "--json")
	var hint *approvalHint
	if !errors.As(err, &hint) {
		t.Fatalf("expected an approval hint, got %v", err)
	}
	if hint.retry != "licenserail import confirm imp_1 --map 100=create" {
		t.Fatalf("retry: %q", hint.retry)
	}
	// Repeating it with the approval sends the identical body.
	if _, err := runImport(t, srv.URL, "import", "confirm", "imp_1", "--map", "100=create", "--approval", "apr_9", "--yes", "--json"); err != nil {
		t.Fatal(err)
	}
	if m, _ := f.confirmed["mapping"].(map[string]interface{}); m["100"] != "create" || f.confirmed["keepSourceKey"] != false {
		t.Fatalf("confirm body: %v", f.confirmed)
	}
}

func TestImportStatusListAndCancelUseTheImportsApi(t *testing.T) {
	fastPolling(t)
	f := &fakeImports{}
	srv := f.server(t)
	defer srv.Close()
	if _, err := runImport(t, srv.URL, "import", "status", "imp_1", "--json"); err != nil {
		t.Fatal(err)
	}
	_, _ = runImport(t, srv.URL, "import", "list", "--status", "completed")
	_, _ = runImport(t, srv.URL, "import", "cancel", "imp_1")
	want := []string{"GET /api/v2/imports/imp_1", "GET /api/v2/imports", "POST /api/v2/imports/imp_1/cancel"}
	for i, w := range want {
		if i >= len(f.requests) || f.requests[i] != w {
			t.Fatalf("requests: %v, want %v", f.requests, want)
		}
	}
}
