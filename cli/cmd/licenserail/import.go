package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// Lemon Squeezy imports (/api/v2/imports, LS-6). A dry run always comes first: `import lemonsqueezy` starts it, waits for the
// report and shows it; `--run` then asks (or takes --yes) and confirms it. The Lemon Squeezy API key comes from --api-key,
// LEMONSQUEEZY_API_KEY or a prompt that doesn't echo, and is never printed.

// pollInterval is how often a running import is read again (tests shorten it).
var pollInterval = 2 * time.Second

// stdinIsTerminal reports whether a person can answer a prompt (tests replace it).
var stdinIsTerminal = func() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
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
			job, err := waitForImport(c, a.arg(1), false)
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
		mapping, err := importMapping(c, a)
		if err != nil {
			return err
		}
		confirm(a, c.cfg, "Importing Lemon Squeezy data")
		return confirmImport(c, a, a.arg(1), mapping)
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
		return errors.New("--run asks for confirmation after the report; add --yes when nobody can answer (scripts, agents, --json)")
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
	job, err = waitForImport(c, id, true)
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
			fmt.Fprintf(os.Stderr, "Not imported. The dry run %s waits for confirmation: licenserail import confirm %s\n", id, id)
			return nil
		}
	}
	return confirmImport(c, a, id, mapping)
}

// confirmImport sends the confirmation (always with both fields, so a repeat with --approval has the identical body) and,
// with --wait (always after `import lemonsqueezy --run` in a terminal), follows the import to its end.
func confirmImport(c *client, a args, id string, mapping map[string]string) error {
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
	job, err = waitForImport(c, id, false)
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
		return "", errors.New("no Lemon Squeezy API key: set LEMONSQUEEZY_API_KEY or pass --api-key")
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

// waitForImport polls until the import leaves the runnable statuses; progress goes to stderr (not with --json).
func waitForImport(c *client, id string, dryRun bool) (map[string]interface{}, error) {
	shown := ""
	for {
		job, err := c.do("GET", "/imports/"+id, nil)
		if err != nil {
			return nil, err
		}
		status := fmt.Sprint(job["status"])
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
		time.Sleep(pollInterval)
	}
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
