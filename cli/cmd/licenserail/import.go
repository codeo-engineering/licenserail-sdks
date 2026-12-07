package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

// Lemon Squeezy imports (/api/v2/imports, LS-6). A dry run always comes first: `import lemonsqueezy` starts it, waits for the
// report and shows it; `--run` then asks (or takes --yes) and confirms it. The Lemon Squeezy API key comes from --api-key,
// LEMONSQUEEZY_API_KEY or a prompt that doesn't echo, and is never printed.

// pollInterval is how often a running import is read again (tests shorten it).
var pollInterval = 2 * time.Second

// maxRetryWait caps the backoff between reads after a transient error, maxRetryAfter a 429's Retry-After (a huge or
// far-future value can't stall the command); after maxTransientFailures failed reads in a row the CLI gives up.
var (
	maxRetryWait         = 30 * time.Second
	maxRetryAfter        = 5 * time.Minute
	maxTransientFailures = 20
)

// defaultWaitTimeout is how long the CLI waits for an import unless --timeout says otherwise (0 = no limit).
const defaultWaitTimeout = 30 * time.Minute

// sleep and now are replaced by tests.
var (
	sleep = time.Sleep
	now   = time.Now
)

// stdinIsTerminal reports whether a person can answer a prompt (tests replace it). A real terminal check: /dev/null and NUL
// are character devices too, so the file mode alone took them for a terminal.
var stdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// inMintty reports whether the CLI runs in Git Bash's mintty on Windows (tests replace it): mintty's pipes aren't a Windows
// console, so a person sitting there looks like "no terminal".
var inMintty = func() bool {
	return runtime.GOOS == "windows" && (os.Getenv("MSYSTEM") != "" || os.Getenv("TERM_PROGRAM") == "mintty")
}

// noTerminalHint is appended to the "no terminal" messages: in Git Bash the fix is winpty or another terminal, not a flag.
func noTerminalHint() string {
	if !inMintty() {
		return ""
	}
	return "\nGit Bash: run `winpty licenserail …` or use Windows Terminal/PowerShell to get the hidden prompt"
}

// readSecret reads a line from the terminal with echo turned off (the Lemon Squeezy API key is never shown).
var readSecret = func() (string, error) {
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	return string(b), err
}

// waitTimeout reads --timeout: a duration such as 90s, 30m or 2h; 0 waits without a limit.
func waitTimeout(a args) (time.Duration, error) {
	if a.bools["timeout"] {
		return 0, errors.New("--timeout needs a duration, e.g. --timeout 1h (0 = no limit)")
	}
	v := strings.TrimSpace(a.get("timeout"))
	if v == "" {
		return defaultWaitTimeout, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("--timeout %q: use a duration such as 90s, 30m or 2h (0 = no limit)", v)
	}
	return d, nil
}

// approvalHint is an approval_required/pending answer with the command that repeats the request exactly (a plain rerun of
// `import lemonsqueezy --run` would start a new dry run instead).
type approvalHint struct {
	err   *apiError
	retry string
}

func (h *approvalHint) Error() string { return h.err.Error() }
func (h *approvalHint) Unwrap() error { return h.err }

func importCmd(c *client, a args) error {
	switch a.arg(0) {
	case "lemonsqueezy", "lemon-squeezy":
		return importLemonSqueezy(c, a)
	case "status", "get":
		if a.arg(1) == "" {
			return errors.New("usage: licenserail import status <imp_...> [--wait]")
		}
		if a.bools["wait"] {
			timeout, err := waitTimeout(a)
			if err != nil {
				return err
			}
			job, err := waitForImport(c, a.arg(1), false, timeout)
			if err != nil {
				return err
			}
			return printImport(c, job, true)
		}
		job, err := c.do("GET", "/imports/"+a.arg(1), nil)
		if err != nil {
			return err
		}
		return printImport(c, job, true)
	case "list", "":
		return list(c, "/imports"+q(map[string]string{"status": a.get("status"), "limit": a.get("limit"), "startingAfter": a.get("starting-after")}),
			[]string{"id", "source", "status", "mode", "createdBy", "createdAt", "keyStored"})
	case "confirm":
		if a.arg(1) == "" {
			return errors.New("usage: licenserail import confirm <imp_...> [--map variant=product ...] [--map-file mapping.json] [--keep-key] [--wait]")
		}
		if _, err := waitTimeout(a); err != nil {
			return err
		}
		mapping, err := importMapping(c, a)
		if err != nil {
			return err
		}
		confirm(a, c.cfg, "Importing Lemon Squeezy data")
		timeout, _ := waitTimeout(a)
		return confirmImport(c, a, a.arg(1), mapping, timeout)
	case "cancel":
		if a.arg(1) == "" {
			return errors.New("usage: licenserail import cancel <imp_...>")
		}
		job, err := c.do("POST", "/imports/"+a.arg(1)+"/cancel", nil)
		if err != nil {
			return err
		}
		return printImport(c, job, false)
	case "skipped":
		if a.arg(1) == "" {
			return errors.New("usage: licenserail import skipped <imp_...> > skipped.csv")
		}
		return importSkipped(c, a.arg(1))
	}
	return fmt.Errorf("unknown import command %q (lemonsqueezy, status, list, confirm, cancel, skipped)", a.arg(0))
}

func importLemonSqueezy(c *client, a args) error {
	if a.bools["run"] && a.bools["dry-run"] {
		return errors.New("--dry-run and --run don't go together: a dry run always comes first; --run confirms it after the report")
	}
	if a.bools["run"] && a.bools["no-wait"] {
		return errors.New("--run waits for the dry-run report before it asks; leave out --no-wait")
	}
	if a.bools["run"] && !a.bools["yes"] && (c.json || !stdinIsTerminal()) {
		hint := ""
		if !c.json {
			hint = noTerminalHint()
		}
		return errors.New("--run asks for confirmation after the report and nobody can answer here (no terminal, or --json): add --yes to import without asking, or leave out --run for a dry run" + hint)
	}
	timeout, err := waitTimeout(a)
	if err != nil {
		return err
	}
	// The mapping is checked before Lemon Squeezy is called, so a typo doesn't cost an import start.
	mapping, err := importMapping(c, a)
	if err != nil {
		return err
	}
	if len(mapping) > 0 && !a.bools["run"] {
		return errors.New("--map and --map-file are used when importing: add --run, or pass them to `licenserail import confirm <id>`")
	}
	if a.bools["keep-key"] && !a.bools["run"] {
		return errors.New("--keep-key is consent for the import: add --run, or pass it to `licenserail import confirm <id>`")
	}
	apiKey, err := lemonSqueezyKey(a)
	if err != nil {
		return err
	}

	job, err := c.do("POST", "/imports", map[string]interface{}{"source": "lemonsqueezy", "apiKey": apiKey, "mode": "dry_run"})
	apiKey = ""
	if err != nil {
		return err
	}
	id := fmt.Sprint(job["id"])
	if a.bools["no-wait"] {
		if !c.json {
			fmt.Fprintf(os.Stderr, "Dry run %s started. Follow it with: licenserail import status %s --wait\n", id, id)
		}
		return printImport(c, job, false)
	}
	if !c.json {
		fmt.Fprintf(os.Stderr, "Dry run %s started: reading Lemon Squeezy (nothing is written yet).\n", id)
	}
	job, err = waitForImport(c, id, true, timeout)
	if err != nil {
		return err
	}
	report, _ := job["report"].(map[string]interface{})
	if !a.bools["run"] {
		if c.json {
			c.print(job)
			return nil
		}
		renderReport(job, report)
		fmt.Printf("\nNothing was imported. To import: licenserail import confirm %s [--map <variant>=<product|create> ...] [--keep-key] [--wait]\n", id)
		return nil
	}
	if !c.json {
		renderReport(job, report)
	}
	if refusal, _ := report["refusalMessage"].(string); refusal != "" {
		return fmt.Errorf("this import can't run here: %s", refusal)
	}
	if !a.bools["yes"] {
		where := "Test"
		if live, _ := job["livemode"].(bool); live {
			where = "LIVE"
		}
		fmt.Fprintf(os.Stderr, "\nImport these keys into %s? [y/N] ", where)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.ToLower(strings.TrimSpace(line)) != "y" {
			// Declined or no answer (end of input) is an exit 1, as everywhere else the CLI asks [y/N].
			return fmt.Errorf("not imported. The dry run %s waits for confirmation: licenserail import confirm %s", id, id)
		}
	}
	return confirmImport(c, a, id, mapping, timeout)
}

// confirmImport sends the confirmation (always with both fields, so a repeat with --approval has the identical body) and,
// with --wait (always after `import lemonsqueezy --run` in a terminal), follows the import to its end.
func confirmImport(c *client, a args, id string, mapping map[string]string, timeout time.Duration) error {
	if a.bools["keep-key"] && !c.json {
		fmt.Fprintln(os.Stderr, "The Lemon Squeezy API key will be kept, encrypted, for live sync: it is used only to read license keys and their activations again when Lemon Squeezy sends an event. Disconnect deletes it.")
	}
	body := map[string]interface{}{"mapping": mapping, "keepSourceKey": a.bools["keep-key"]}
	job, err := c.do("POST", "/imports/"+id+"/confirm", body)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			if er, ok := ae.Body["error"].(map[string]interface{}); ok && (er["code"] == "approval_required" || er["code"] == "approval_pending") {
				return &approvalHint{ae, retryConfirmCommand(id, mapping, a)}
			}
		}
		return err
	}
	if !a.bools["wait"] && !(a.bools["run"] && !c.json) {
		if !c.json {
			fmt.Fprintf(os.Stderr, "Import %s confirmed. Follow it with: licenserail import status %s --wait\n", id, id)
		}
		return printImport(c, job, false)
	}
	job, err = waitForImport(c, id, false, timeout)
	if err != nil {
		return err
	}
	return printImport(c, job, true)
}

func retryConfirmCommand(id string, mapping map[string]string, a args) string {
	parts := []string{"licenserail import confirm", id}
	keys := make([]string, 0, len(mapping))
	for k := range mapping {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, "--map", k+"="+mapping[k])
	}
	if a.bools["keep-key"] {
		parts = append(parts, "--keep-key")
	}
	return strings.Join(parts, " ")
}

// lemonSqueezyKey: --api-key, then LEMONSQUEEZY_API_KEY, then a prompt without echo.
func lemonSqueezyKey(a args) (string, error) {
	if v := strings.TrimSpace(a.get("api-key")); v != "" {
		return v, nil
	}
	if a.bools["api-key"] {
		return "", errors.New("--api-key needs a value (or set LEMONSQUEEZY_API_KEY, or leave it out to be asked)")
	}
	if v := strings.TrimSpace(os.Getenv("LEMONSQUEEZY_API_KEY")); v != "" {
		return v, nil
	}
	if !stdinIsTerminal() {
		return "", errors.New("no terminal to ask for the Lemon Squeezy API key: pass --api-key or set LEMONSQUEEZY_API_KEY" + noTerminalHint())
	}
	fmt.Fprint(os.Stderr, "Lemon Squeezy API key (Settings → API in Lemon Squeezy; not shown while you type): ")
	key, err := readSecret()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if key = strings.TrimSpace(key); key == "" {
		return "", errors.New("no Lemon Squeezy API key given")
	}
	return key, nil
}

// importMapping reads --map-file (a JSON object variant → product) and then --map variant=product flags (they win). A product
// may be given by code; it is turned into its id. "create" makes a new product.
func importMapping(c *client, a args) (map[string]string, error) {
	mapping := map[string]string{}
	if file := a.get("map-file"); file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("--map-file: %w", err)
		}
		var fromFile map[string]string
		if err := json.Unmarshal(raw, &fromFile); err != nil {
			return nil, fmt.Errorf("--map-file must be a JSON object of variant → product id, code or \"create\": %w", err)
		}
		for k, v := range fromFile {
			mapping[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	for _, kv := range a.flags["map"] {
		k, v, ok := strings.Cut(kv, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("--map %q: use <variant>=<product id, code or create>, e.g. --map 100=prod_... or --map 101=create", kv)
		}
		mapping[k] = v
	}
	if a.bools["map"] {
		return nil, errors.New("--map needs <variant>=<product>")
	}
	for k, v := range mapping {
		if strings.EqualFold(v, "create") {
			mapping[k] = "create"
			continue
		}
		id, err := productID(c, v)
		if err != nil {
			return nil, fmt.Errorf("--map %s=%s: %w", k, v, err)
		}
		mapping[k] = id
	}
	return mapping, nil
}

var runnableImport = map[string]bool{"dry_run_pending": true, "import_pending": true, "running": true}

// waitForImport polls until the import leaves the runnable statuses; progress goes to stderr (not with --json). A transient
// error (429, 5xx, network) is retried with backoff (a 429's Retry-After is honoured); after timeout (0 = none) it gives up
// with the id and the command that keeps following the import, which goes on running on the server.
func waitForImport(c *client, id string, dryRun bool, timeout time.Duration) (map[string]interface{}, error) {
	if c.cfg.Token == "" {
		return nil, errors.New("not signed in: run `licenserail login`")
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = now().Add(timeout)
	}
	shown, status, failures := "", "", 0
	for {
		job, err := c.do("GET", "/imports/"+id, nil)
		var wait time.Duration
		if err != nil {
			retryAfter, transient := transientError(err)
			failures++
			if !transient || failures >= maxTransientFailures {
				if !c.json && shown != "" {
					fmt.Fprintln(os.Stderr)
				}
				return nil, err
			}
			wait = min(retryAfter, maxRetryAfter)
			if wait == 0 {
				wait = backoff(failures)
			}
			if !c.json {
				line := fmt.Sprintf("can't read %s right now (%v); trying again in %s", id, err, wait.Round(time.Second))
				fmt.Fprintf(os.Stderr, "\r%-78s\n", line)
				shown = ""
			}
		} else {
			failures = 0
			status = fmt.Sprint(job["status"])
			if !c.json {
				if line := progressLine(job); line != shown {
					fmt.Fprintf(os.Stderr, "\r%-78s", line)
					shown = line
				}
			}
			if !runnableImport[status] {
				if !c.json && shown != "" {
					fmt.Fprintln(os.Stderr)
				}
				switch status {
				case "failed":
					return job, fmt.Errorf("import %s failed: %v", id, firstNonEmpty(fmt.Sprint(job["error"]), "no reason given"))
				case "cancelled":
					return job, fmt.Errorf("import %s was cancelled", id)
				}
				if dryRun && status != "dry_run_ready" {
					return job, fmt.Errorf("import %s is %s, not a finished dry run", id, status)
				}
				return job, nil
			}
			wait = pollInterval
		}
		if !deadline.IsZero() && now().Add(wait).After(deadline) {
			if !c.json && shown != "" {
				fmt.Fprintln(os.Stderr)
			}
			state := ""
			if status != "" {
				state = " is still " + status + " and"
			}
			return nil, fmt.Errorf("stopped waiting after %s: import %s%s keeps running on the server. Check it with: licenserail import status %s --wait [--timeout 0]",
				timeout, id, state, id)
		}
		sleep(wait)
	}
}

// transientError says whether a failed read is worth repeating (429, 5xx, a network error or an unreadable answer) and how
// long a 429 asked to wait.
func transientError(err error) (time.Duration, bool) {
	var ae *apiError
	if !errors.As(err, &ae) {
		return 0, true
	}
	if ae.Status == http.StatusTooManyRequests {
		return retryAfter(ae.RetryAfter), true
	}
	return 0, ae.Status >= 500
}

func retryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// backoff doubles from the poll interval per failure in a row, up to maxRetryWait.
func backoff(failures int) time.Duration {
	d := pollInterval
	for i := 1; i < failures && d < maxRetryWait; i++ {
		d *= 2
	}
	if d > maxRetryWait {
		d = maxRetryWait
	}
	return d
}

func progressLine(job map[string]interface{}) string {
	status := fmt.Sprint(job["status"])
	p, _ := job["progress"].(map[string]interface{})
	if p == nil {
		return status + "…"
	}
	line := fmt.Sprintf("%s: %v, keys %s/%s", status, p["phase"], cell(p["keysDone"]), cell(p["keysTotal"]))
	if n, _ := p["instancesTotal"].(float64); n > 0 {
		line += fmt.Sprintf(", activations %s/%s", cell(p["instancesDone"]), cell(p["instancesTotal"]))
	}
	if e, _ := job["error"].(string); e != "" {
		line += " (" + e + ")"
	}
	return line
}

// printImport prints the job: the whole object with --json, else a summary (with the report's counts when asked).
func printImport(c *client, job map[string]interface{}, withReport bool) error {
	if c.json {
		c.print(job)
		return nil
	}
	fmt.Printf("%v  %v  %v\n", job["id"], job["status"], job["mode"])
	if e, _ := job["error"].(string); e != "" {
		fmt.Println("Error:", e)
	}
	if report, _ := job["report"].(map[string]interface{}); withReport && report != nil {
		renderReport(job, report)
	}
	if fmt.Sprint(job["status"]) == "completed" {
		fmt.Printf("Done. Apps switch https://api.lemonsqueezy.com to the LicenseRail base URL + /lemonsqueezy. Skipped rows: licenserail import skipped %v\n", job["id"])
	}
	return nil
}

func renderReport(job map[string]interface{}, r map[string]interface{}) {
	if r == nil {
		return
	}
	n := func(m map[string]interface{}, k string) string { return cell(m[k]) }
	keys, _ := r["keys"].(map[string]interface{})
	inst, _ := r["instances"].(map[string]interface{})
	fmt.Println()
	if stores, _ := r["stores"].([]interface{}); len(stores) > 0 {
		names := []string{}
		for _, s := range stores {
			if m, ok := s.(map[string]interface{}); ok {
				names = append(names, fmt.Sprintf("%v (%v)", m["name"], m["id"]))
			}
		}
		fmt.Println("Store:       ", strings.Join(names, ", "))
	}
	if tm, ok := r["sourceTestMode"].(bool); ok {
		mode := "live mode"
		if tm {
			mode = "test mode"
		}
		fmt.Println("Lemon Squeezy:", mode)
	}
	if keys != nil {
		if fmt.Sprint(job["mode"]) == "dry_run" || fmt.Sprint(job["status"]) == "dry_run_ready" {
			fmt.Printf("Keys:         %s (new %s, already imported %s, collisions %s, invalid %s)\n", n(keys, "total"), n(keys, "new"), n(keys, "existing"),
				n(keys, "collisions"), n(keys, "invalid"))
		} else {
			fmt.Printf("Keys:         %s (created %s, updated %s, unchanged %s, collisions %s, invalid %s)\n", n(keys, "total"), n(keys, "created"),
				n(keys, "updated"), n(keys, "unchanged"), n(keys, "collisions"), n(keys, "invalid"))
		}
		if by, _ := keys["byStatus"].(map[string]interface{}); len(by) > 0 {
			fmt.Println("By status:   ", sortedPairs(by))
		}
		fmt.Printf("Unlimited:    %s   Subscription keys: %s   Refunded: %s   Without customer: %s\n", n(keys, "unlimited"), n(keys, "subscription"),
			n(keys, "refunded"), n(keys, "withoutCustomer"))
	}
	if inst != nil {
		fmt.Printf("Activations:  %s\n", n(inst, "total"))
	}
	if variants, _ := r["variants"].([]interface{}); len(variants) > 0 {
		fmt.Println("Variants → products (change with --map <variant>=<product|create>):")
		for _, v := range variants {
			m, _ := v.(map[string]interface{})
			target := fmt.Sprintf("new product %v (%v)", m["name"], m["code"])
			if m["action"] == "existing" {
				target = fmt.Sprintf("existing product %v", m["productId"])
			}
			if done, _ := m["alreadyImported"].(bool); done {
				target += ", imported before (keeps it)"
			}
			fmt.Printf("  %v  %v / %v  %v keys → %s\n", m["key"], firstNonEmpty(cell(m["productName"])), firstNonEmpty(cell(m["variantName"])), cell(m["keys"]), target)
		}
	}
	if w, _ := r["warnings"].([]interface{}); len(w) > 0 {
		for _, x := range w {
			fmt.Println("Warning:", x)
		}
	}
	if refusal, _ := r["refusalMessage"].(string); refusal != "" {
		fmt.Println("Refused:", refusal)
	}
	fmt.Println("Cost:         free")
}

func sortedPairs(m map[string]interface{}) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + " " + cell(m[k])
	}
	return strings.Join(parts, ", ")
}

// importSkipped writes the skipped-rows CSV to stdout.
func importSkipped(c *client, id string) error {
	if c.cfg.Token == "" {
		return errors.New("not signed in: run `licenserail login`")
	}
	res, err := c.send(http.MethodGet, "/api/v2/imports/"+id+"/skipped.csv", nil, "")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 400 {
		out := map[string]interface{}{}
		_ = json.Unmarshal(raw, &out)
		return &apiError{res.StatusCode, out, res.Header.Get("Retry-After")}
	}
	_, err = os.Stdout.Write([]byte(strings.TrimPrefix(string(raw), "\uFEFF")))
	return err
}
