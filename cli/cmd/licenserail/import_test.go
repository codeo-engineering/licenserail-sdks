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

// The null device is a character device; it must not pass for a terminal (a prompt would read EOF and go on).
func TestNullDeviceIsNotATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	if stdinIsTerminal() {
		t.Fatal("the null device was taken for a terminal")
	}
}

func TestImportKeyPromptWithoutATerminalNamesTheFlagAndVariable(t *testing.T) {
	fastPolling(t)
	t.Setenv("LEMONSQUEEZY_API_KEY", "")
	_, a := command([]string{"import", "lemonsqueezy"})
	_, err := lemonSqueezyKey(a)
	if err == nil || !strings.Contains(err.Error(), "no terminal") || !strings.Contains(err.Error(), "--api-key") || !strings.Contains(err.Error(), "LEMONSQUEEZY_API_KEY") {
		t.Fatalf("got %v", err)
	}
}

// withStdin makes stdin a terminal whose person types input (empty = end of input at once).
func withStdin(t *testing.T, input string) {
	t.Helper()
	r, w, _ := os.Pipe()
	_, _ = w.WriteString(input)
	w.Close()
	old := os.Stdin
	os.Stdin = r
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { os.Stdin = old; r.Close() })
}

func TestImportRunDeclinedOrUnansweredFailsAndImportsNothing(t *testing.T) {
	for name, input := range map[string]string{"declined": "n\n", "end of input": ""} {
		t.Run(name, func(t *testing.T) {
			fastPolling(t)
			withStdin(t, input)
			f := &fakeImports{}
			srv := f.server(t)
			defer srv.Close()
			t.Setenv("LEMONSQUEEZY_API_KEY", lsKey)
			_, err := runImport(t, srv.URL, "import", "lemonsqueezy", "--run")
			if err == nil || !strings.Contains(err.Error(), "import confirm imp_1") {
				t.Fatalf("expected a failure naming the waiting dry run, got %v", err)
			}
			if f.confirmed != nil {
				t.Fatal("confirmed without a yes")
			}
		})
	}
}

func TestImportRunAnsweredYesImports(t *testing.T) {
	fastPolling(t)
	withStdin(t, "y\n")
	f := &fakeImports{}
	srv := f.server(t)
	defer srv.Close()
	t.Setenv("LEMONSQUEEZY_API_KEY", lsKey)
	if _, err := runImport(t, srv.URL, "import", "lemonsqueezy", "--run"); err != nil {
		t.Fatal(err)
	}
	if f.confirmed == nil {
		t.Fatal("not confirmed after y")
	}
}

// fakeClock replaces sleep and now: sleeping moves the clock and is recorded.
func fakeClock(t *testing.T) *[]time.Duration {
	slept := &[]time.Duration{}
	clock := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	oldSleep, oldNow, oldPoll := sleep, now, pollInterval
	sleep = func(d time.Duration) { *slept = append(*slept, d); clock = clock.Add(d) }
	now = func() time.Time { return clock }
	pollInterval = time.Second
	t.Cleanup(func() { sleep, now, pollInterval = oldSleep, oldNow, oldPoll })
	return slept
}

func TestWaitRetriesTransientErrorsAndHonoursRetryAfter(t *testing.T) {
	slept := fakeClock(t)
	reads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		w.Header().Set("Content-Type", "application/json")
		switch reads {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"Down for a moment."}}`))
		case 2:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html>bad gateway</html>`))
		case 3:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"Too many requests."}}`))
		default:
			_, _ = w.Write([]byte(`{"id":"imp_1","status":"completed","mode":"import"}`))
		}
	}))
	defer srv.Close()
	c := &client{cfg: &config{APIURL: srv.URL, Token: "lr_test_x", TokenIsKey: true}, json: true}
	job, err := waitForImport(c, "imp_1", false, time.Hour)
	if err != nil || job["status"] != "completed" {
		t.Fatalf("job %v, err %v", job, err)
	}
	want := []time.Duration{time.Second, 2 * time.Second, 7 * time.Second}
	if len(*slept) != len(want) {
		t.Fatalf("slept %v, want %v", *slept, want)
	}
	for i := range want {
		if (*slept)[i] != want[i] {
			t.Fatalf("slept %v, want %v", *slept, want)
		}
	}
}

// A Retry-After of an hour (or a date far ahead) is capped, and the backoff never grows past maxRetryWait.
func TestWaitCapsRetryAfterAndBackoff(t *testing.T) {
	slept := fakeClock(t)
	reads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		w.Header().Set("Content-Type", "application/json")
		switch {
		case reads == 1:
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"Too many requests."}}`))
		case reads <= 10:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"Down for a moment."}}`))
		default:
			_, _ = w.Write([]byte(`{"id":"imp_1","status":"completed","mode":"import"}`))
		}
	}))
	defer srv.Close()
	c := &client{cfg: &config{APIURL: srv.URL, Token: "lr_test_x", TokenIsKey: true}, json: true}
	if _, err := waitForImport(c, "imp_1", false, 0); err != nil {
		t.Fatal(err)
	}
	if len(*slept) != 10 || (*slept)[0] != maxRetryAfter {
		t.Fatalf("slept %v: the first wait must be capped at %s", *slept, maxRetryAfter)
	}
	for i, d := range (*slept)[1:] {
		if d > maxRetryWait {
			t.Fatalf("backoff %d was %s, over %s", i+2, d, maxRetryWait)
		}
	}
	if (*slept)[9] != maxRetryWait {
		t.Fatalf("slept %v: the backoff should have reached %s", *slept, maxRetryWait)
	}
}

// After maxTransientFailures failed reads in a row the CLI gives up: exactly that many reads, not one more.
func TestWaitGivesUpAfterTheFailureCap(t *testing.T) {
	fakeClock(t)
	reads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"Down."}}`))
	}))
	defer srv.Close()
	c := &client{cfg: &config{APIURL: srv.URL, Token: "lr_test_x", TokenIsKey: true}, json: true}
	if _, err := waitForImport(c, "imp_1", false, 0); err == nil {
		t.Fatal("kept waiting through endless 503s")
	}
	if reads != maxTransientFailures {
		t.Fatalf("%d reads, want %d", reads, maxTransientFailures)
	}
}

// In Git Bash (mintty) the "no terminal" messages say how to get a prompt; elsewhere they don't.
func TestNoTerminalMessagesHintAtWinptyInGitBash(t *testing.T) {
	fastPolling(t)
	old := inMintty
	t.Cleanup(func() { inMintty = old })
	t.Setenv("LEMONSQUEEZY_API_KEY", "")
	_, a := command([]string{"import", "lemonsqueezy"})

	inMintty = func() bool { return true }
	if _, err := lemonSqueezyKey(a); err == nil || !strings.Contains(err.Error(), "winpty licenserail") {
		t.Fatalf("got %v", err)
	}
	t.Setenv("LEMONSQUEEZY_API_KEY", lsKey)
	if _, err := runImport(t, "http://127.0.0.1:1", "import", "lemonsqueezy", "--run"); err == nil || !strings.Contains(err.Error(), "winpty") {
		t.Fatalf("got %v", err)
	}

	inMintty = func() bool { return false }
	t.Setenv("LEMONSQUEEZY_API_KEY", "")
	if _, err := lemonSqueezyKey(a); err == nil || strings.Contains(err.Error(), "winpty") {
		t.Fatalf("got %v", err)
	}
}

func TestWaitStopsAtOnceOnAClientError(t *testing.T) {
	fakeClock(t)
	f := &fakeImports{}
	srv := f.server(t)
	defer srv.Close()
	c := &client{cfg: &config{APIURL: srv.URL, Token: "lr_test_x", TokenIsKey: true}, json: true}
	if _, err := waitForImport(c, "imp_404", false, time.Hour); err == nil || !strings.Contains(err.Error(), "resource_missing") {
		t.Fatalf("got %v", err)
	}
	if len(f.requests) != 1 {
		t.Fatalf("a 404 was retried: %v", f.requests)
	}
}

func TestWaitTimeoutNamesTheJobAndHowToFollowIt(t *testing.T) {
	slept := fakeClock(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"imp_1","status":"running","mode":"import"}`))
	}))
	defer srv.Close()
	_, err := runImport(t, srv.URL, "import", "status", "imp_1", "--wait", "--timeout", "10s", "--json")
	if err == nil || !strings.Contains(err.Error(), "imp_1") || !strings.Contains(err.Error(), "licenserail import status imp_1 --wait") || !strings.Contains(err.Error(), "running") {
		t.Fatalf("got %v", err)
	}
	var total time.Duration
	for _, d := range *slept {
		total += d
	}
	if total > 10*time.Second {
		t.Fatalf("waited %s past a 10s timeout", total)
	}
	if _, err := runImport(t, srv.URL, "import", "status", "imp_1", "--wait", "--timeout", "30"); err == nil || !strings.Contains(err.Error(), "--timeout") {
		t.Fatalf("a duration without a unit: %v", err)
	}
	if d, err := waitTimeout(parse([]string{"--timeout", "0"})); err != nil || d != 0 {
		t.Fatalf("--timeout 0: %v %v", d, err)
	}
	if d, _ := waitTimeout(parse(nil)); d != defaultWaitTimeout {
		t.Fatalf("default timeout %v", d)
	}
}
