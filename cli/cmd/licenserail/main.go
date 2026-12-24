// licenserail: command-line interface for the LicenseRail API (working name; alias lr).
// Agent-friendly: --json gives stable machine output, every write sends an Idempotency-Key, and irreversible Live actions
// print an approval URL for a person instead of acting.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const version = "0.1.10"

// ---------------------------------------------------------------- config

type tenantRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	Role string `json:"role"`
}

type config struct {
	APIURL      string      `json:"apiUrl"`
	Token       string      `json:"token,omitempty"`
	TokenIsKey  bool        `json:"tokenIsKey,omitempty"`
	Tenant      string      `json:"tenant,omitempty"`
	Environment string      `json:"environment,omitempty"`
	Tenants     []tenantRef `json:"tenants,omitempty"`
	Email       string      `json:"email,omitempty"`
}

func configPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "licenserail", "config.json")
}

func loadConfig() *config {
	c := &config{APIURL: "https://api.licenserail.com", Environment: "test"}
	if b, err := os.ReadFile(configPath()); err == nil {
		_ = json.Unmarshal(b, c)
	}
	if v := os.Getenv("LICENSERAIL_API_URL"); v != "" {
		c.APIURL = v
	}
	if v := os.Getenv("LICENSERAIL_API_KEY"); v != "" {
		c.Token, c.TokenIsKey = v, true
	}
	if v := os.Getenv("LICENSERAIL_ENV"); v != "" {
		c.Environment = v
	}
	return c
}

func (c *config) save() error {
	if err := os.MkdirAll(filepath.Dir(configPath()), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	// The token is in it: a new 0600 file moved into place, so an existing file's wider mode, or a link planted under its
	// name, is replaced rather than followed (26007-312).
	f, err := os.CreateTemp(filepath.Dir(configPath()), "config.*.tmp")
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(f.Name(), configPath())
	}
	if werr != nil {
		_ = os.Remove(f.Name())
	}
	return werr
}

// ---------------------------------------------------------------- arguments

type args struct {
	pos    []string
	flags  map[string][]string
	bools  map[string]bool
}

var boolFlags = map[string]bool{"json": true, "help": true, "version": true, "yes": true, "live": true, "restricted": true, "floating": true, "pem": true, "agent": true, "clear-expiry": true, "no-wait": true, "ban": true, "run": true, "dry-run": true, "keep-key": true, "wait": true, "consent": true}

func parse(raw []string) args {
	a := args{flags: map[string][]string{}, bools: map[string]bool{}}
	for i := 0; i < len(raw); i++ {
		s := raw[i]
		if !strings.HasPrefix(s, "--") {
			a.pos = append(a.pos, s)
			continue
		}
		name := strings.TrimPrefix(s, "--")
		if k, v, ok := strings.Cut(name, "="); ok {
			a.flags[k] = append(a.flags[k], v)
		} else if boolFlags[name] || i+1 >= len(raw) || strings.HasPrefix(raw[i+1], "--") {
			a.bools[name] = true
		} else {
			a.flags[name] = append(a.flags[name], raw[i+1])
			i++
		}
	}
	return a
}

func (a args) get(name string) string {
	if v := a.flags[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

func (a args) arg(i int) string {
	if i < len(a.pos) {
		return a.pos[i]
	}
	return ""
}

// ---------------------------------------------------------------- HTTP

type apiError struct {
	Status     int
	Body       map[string]interface{}
	RetryAfter string
}

// Error reads the management API's {"error":{code,message}}, the client API's {code,message} and ProblemDetails
// ({title,detail}, used by the sign-in endpoints); a bare status is the last resort.
func (e *apiError) Error() string {
	msg := ""
	if er, ok := e.Body["error"].(map[string]interface{}); ok {
		msg = fmt.Sprintf("%v (%v)", er["message"], er["code"])
	} else if m, ok := e.Body["message"].(string); ok {
		msg = m
		if code, ok := e.Body["code"].(string); ok {
			msg += " (" + code + ")"
		}
	} else if d, ok := e.Body["detail"].(string); ok && d != "" {
		msg = d
	} else if t, ok := e.Body["title"].(string); ok && t != "" {
		msg = t
	} else {
		msg = fmt.Sprintf("HTTP %d", e.Status)
	}
	if e.Status == http.StatusTooManyRequests {
		if e.RetryAfter != "" {
			msg += " (too many requests; try again in " + e.RetryAfter + " seconds)"
		} else if !strings.Contains(strings.ToLower(msg), "too many") {
			msg += " (too many requests; try again later)"
		}
	}
	return msg
}

type client struct {
	cfg      *config
	json     bool
	approval string
	// idempotency is the caller's --idempotency-key: running the same command again with it can't apply a write twice.
	idempotency string
	writes      int
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *client) do(method, path string, body interface{}) (map[string]interface{}, error) {
	if c.cfg.Token == "" && !strings.HasPrefix(path, "/api/auth/") {
		return nil, errors.New("not signed in: run `licenserail login`")
	}
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	if !strings.HasPrefix(path, "/api/") {
		path = "/api/v2" + path
	}
	key := ""
	if method != http.MethodGet {
		c.writes++
		switch {
		case c.idempotency == "":
			key = "cli-" + newID()
		case c.writes == 1:
			key = c.idempotency
		default: // a command with several writes: each its own key, derived from the caller's
			key = fmt.Sprintf("%s-%d", c.idempotency, c.writes)
		}
	}
	// A write lost to a network error is sent once more with the same key, so it can't be applied twice.
	res, err := c.send(method, path, payload, key)
	if err != nil && key != "" {
		res, err = c.send(method, path, payload, key)
	}
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := map[string]interface{}{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("unexpected response (%d): %s", res.StatusCode, string(raw))
		}
	}
	if res.StatusCode >= 400 {
		return out, &apiError{res.StatusCode, out, res.Header.Get("Retry-After")}
	}
	return out, nil
}

func (c *client) send(method, path string, payload []byte, idempotencyKey string) (*http.Response, error) {
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.cfg.APIURL, "/")+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "licenserail-cli/"+version)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	if !c.cfg.TokenIsKey {
		req.Header.Set("X-Environment", c.cfg.Environment)
		if c.cfg.Tenant != "" {
			req.Header.Set("X-Tenant", c.cfg.Tenant)
		}
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	if c.approval != "" {
		req.Header.Set("Approval-Id", c.approval)
	}
	return (&http.Client{Timeout: 60 * time.Second}).Do(req)
}

// ---------------------------------------------------------------- output

func (c *client) print(v map[string]interface{}, columns ...string) {
	if c.json {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
		return
	}
	if data, ok := v["data"].([]interface{}); ok {
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, strings.ToUpper(strings.Join(columns, "\t")))
		for _, item := range data {
			m, _ := item.(map[string]interface{})
			cells := make([]string, len(columns))
			for i, col := range columns {
				cells[i] = cell(m[col])
			}
			fmt.Fprintln(w, strings.Join(cells, "\t"))
		}
		w.Flush()
		if more, _ := v["hasMore"].(bool); more {
			fmt.Printf("More: --starting-after %v\n", v["nextCursor"])
		}
		return
	}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\n", k, cell(v[k]))
	}
	w.Flush()
}

func cell(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return "-"
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// jsonOutput is --json: errors are printed as JSON on stdout too, so a script or agent parses one format (they were plain text).
var jsonOutput bool

func fail(err error) {
	var ae *apiError
	if jsonOutput {
		body := map[string]interface{}{"error": map[string]interface{}{"message": err.Error()}}
		if errors.As(err, &ae) {
			if _, ok := ae.Body["error"]; ok {
				body = ae.Body
			} else if len(ae.Body) > 0 {
				body = map[string]interface{}{"error": ae.Body}
			}
			if er, ok := body["error"].(map[string]interface{}); ok {
				er["status"] = ae.Status
				var hint *approvalHint
				if errors.As(err, &hint) {
					er["retryCommand"] = hint.retry + " --approval " + fmt.Sprint(er["approvalId"])
				}
			}
		}
		out, _ := json.MarshalIndent(body, "", "  ")
		fmt.Println(string(out))
		if er, ok := body["error"].(map[string]interface{}); ok && (er["code"] == "approval_required" || er["code"] == "approval_pending") {
			os.Exit(3)
		}
		os.Exit(1)
	}
	var hint *approvalHint
	if errors.As(err, &hint) {
		if er, ok := hint.err.Body["error"].(map[string]interface{}); ok {
			fmt.Fprintf(os.Stderr, "This Live action needs a person's approval.\nApprove it here: %v\nThen run: %s --approval %v\n", er["approvalUrl"], hint.retry, er["approvalId"])
			os.Exit(3)
		}
	}
	if errors.As(err, &ae) {
		if er, ok := ae.Body["error"].(map[string]interface{}); ok && (er["code"] == "approval_required" || er["code"] == "approval_pending") {
			fmt.Fprintf(os.Stderr, "This Live action needs a person's approval.\nApprove it here: %v\nThen run the same command again with --approval %v\n", er["approvalUrl"], er["approvalId"])
			os.Exit(3)
		}
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func confirm(a args, cfg *config, what string) {
	if a.bools["yes"] || cfg.Environment != "live" && !strings.Contains(cfg.Token, "_live_") {
		return
	}
	fmt.Fprintf(os.Stderr, "%s in LIVE. Continue? [y/N] ", what)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.ToLower(strings.TrimSpace(line)) != "y" {
		fmt.Fprintln(os.Stderr, "Cancelled.")
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`licenserail ` + version + ` — LicenseRail from the command line (alias: lr)

  login [--email you@company.com] [--token <api-key>]   sign in with an emailed code (first sign-in creates your organization)
        --email <e> --no-wait, then --login-id <id> --code <code>   the same in two steps, for scripts and agents
  logout | whoami
  tenants list | use <slug>          env use live|test | show
  products list|get <id>|delete <id>
           create --code --name [--offline-grace-days N] [--trial-days N] [--trials-on-vms true|false] [--meta k=v ...]
           update <id> [--name] [--offline-grace-days N] [--trial-days N] [--trials-on-vms true|false] [--meta k=v ...]
  features list --product <product>|create --product <product> --code [--name]|delete --product <product> <featureId>
  customers list|get <id>|create --name [--email --contact --phone --notes]|update <id> [same flags]|delete <id>
  licenses list [--product --customer --status --q]|get <id>
           create --product <product> [--customer <id>] [--kind trial] [--expires 2027-01-01] [--seats N (0 = unlimited)] [--floating --lease-minutes N]
                  [--feature a --feature b] [--meta k=v ...] [--licensee --notes] [--count N]
           update <id> [--expires date|none] [--seats N (0 = unlimited)] [--floating=true|false] [--lease-minutes N] [--feature a --feature b]
                  [--meta k=v ...] [--licensee --notes --kind]
           suspend|resume|revoke|delete <id>    transfer <id> --customer <id>
  activations list --license <id> | deactivate <id> [--ban]
  events list [--type license.*] [--starting-after <id>] | tail
  keys list | create --name [--scope licenses:read --scope ...] [--agent] | delete <id>
  webhooks list | create --url <https://...> [--event license.* ...] | test <id> | deliveries <id> | delete <id>
  import lemonsqueezy [--dry-run] [--no-wait]   dry run: reads Lemon Squeezy, shows the report, writes nothing
         lemonsqueezy --run [--map <variant>=<product|create> ...] [--map-file mapping.json] [--keep-key] [--yes]
                     dry run, report, confirmation, then the import with progress. The Lemon Squeezy key is asked for without
                     echo; --api-key or LEMONSQUEEZY_API_KEY also work but can leave it in shell history
         confirm <imp_...> [--map ...] [--map-file ...] [--keep-key] [--wait] | status <imp_...> [--wait] | list [--status s]
         waiting stops after --timeout (default 30m, 0 = no limit; e.g. 90s, 2h); the import keeps running on the server
         cancel <imp_...> | skipped <imp_...> (CSV)
  connector stripe status | connect [--consent] | replace-key [--consent]   the Stripe restricted key is asked for without echo
                   (STRIPE_API_KEY also works; --api-key can stay in shell history); --consent accepts the consent text shown
                   rotate-webhook | settings [--email-key true|false] [--refund-action suspend|revoke|none] | disconnect
                   prices | map <price_...> --product <product> [--seats N (0 = unlimited)] [--feature a ...] [--duration 12m]
                   unmap <price_...> | events [--status failed|needs_mapping|...] | retry <sce_...>
  public-key [--pem]
  test activate [--product <code>] [--key <license-key>]   exits 1 when the activation fails
  init <dotnet|typescript|python|go|rust|java|swift|cpp|php> [--product <code>]
  mcp config [--client claude|cursor|vscode]
  billing balance | usage   (credit is added in the dashboard)
  docs search <query>

<product> is a product id (prod_...) or its code. Repeat a flag to pass several values. Unknown flags are refused.
In Test, licenses end with the month they were created in, whatever --expires says.
List commands take --limit N and --starting-after <id>.
Global: --json (machine output), --yes (skip Live confirmation), --approval <apr_...> (repeat an approved action),
  --idempotency-key <your id> (running the same command again with the same key can't apply a write twice).
Env: LICENSERAIL_API_KEY, LICENSERAIL_ENV, LICENSERAIL_API_URL.
`)
}

func main() {
	// Global flags may come before or after the command (`licenserail --json products list` = `licenserail products list --json`).
	cmd, a := command(os.Args[1:])
	if a.bools["version"] || cmd == "version" {
		fmt.Println(version)
		return
	}
	// --help anywhere shows the help and never runs the command (`login --help` used to start a real sign-in).
	if cmd == "" || cmd == "help" || a.bools["help"] || a.bools["h"] || slices.Contains(a.pos, "-h") {
		usage()
		return
	}
	jsonOutput = a.bools["json"]
	if f := unknownFlag(a); f != "" {
		fail(fmt.Errorf("unknown flag --%s (run `licenserail help`)", f))
	}
	cfg := loadConfig()
	c := &client{cfg: cfg, json: a.bools["json"], approval: a.get("approval"), idempotency: a.get("idempotency-key")}
	if err := run(c, cmd, a); err != nil {
		fail(err)
	}
}

// knownFlags lists every flag some command reads. Anything else is refused instead of silently ignored, so a typo or an
// unsupported option (say `products create --trial-day 7`) fails loudly.
var knownFlags = map[string]bool{
	"agent": true, "api-key": true, "consent": true, "duration": true, "email-key": true, "refund-action": true, "dry-run": true, "keep-key": true, "map": true, "map-file": true, "run": true, "wait": true, "timeout": true, "approval": true, "idempotency-key": true, "ban": true, "clear-expiry": true, "client": true, "code": true, "contact": true, "count": true,
	"customer": true, "email": true, "event": true, "expires": true, "feature": true, "floating": true, "h": true, "help": true,
	"json": true, "key": true, "kind": true, "lease-minutes": true, "license": true, "licensee": true, "limit": true, "live": true,
	"login-id": true, "meta": true, "name": true, "no-wait": true, "notes": true, "offline-grace-days": true, "pem": true, "phone": true,
	"product": true, "q": true, "restricted": true, "scope": true, "seats": true, "starting-after": true, "status": true,
	"token": true, "trial-days": true, "trials-on-vms": true, "type": true, "url": true, "version": true, "yes": true,
}

func unknownFlag(a args) string {
	for k := range a.bools {
		if !knownFlags[k] {
			return k
		}
	}
	for k := range a.flags {
		if !knownFlags[k] {
			return k
		}
	}
	return ""
}

// command splits the arguments into the command (the first word that isn't a flag) and the rest.
func command(raw []string) (string, args) {
	a := parse(raw)
	if len(a.pos) == 0 {
		return "", a
	}
	cmd := a.pos[0]
	a.pos = a.pos[1:]
	return cmd, a
}

// meta turns --meta k=v pairs into an object (numbers and booleans are kept as such).
func meta(a args) map[string]interface{} {
	m := map[string]interface{}{}
	for _, kv := range a.flags["meta"] {
		k, v, _ := strings.Cut(kv, "=")
		if n, err := strconv.ParseFloat(v, 64); err == nil {
			m[k] = n
		} else if b, err := strconv.ParseBool(v); err == nil {
			m[k] = b
		} else if v == "null" {
			m[k] = nil
		} else {
			m[k] = v
		}
	}
	return m
}

// intFlag reads a whole-number flag. A value that isn't a number, or a flag given without one (`--seats` at the end,
// `--seats=`), stops the command: it used to be sent as 0 or dropped, and --seats 0 means unlimited activations.
func intFlag(a args, flag string) (int, bool) {
	n, ok, err := parseIntFlag(a, flag)
	if err != nil {
		fail(err)
	}
	return n, ok
}

func parseIntFlag(a args, flag string) (int, bool, error) {
	vs, given := a.flags[flag]
	if !given {
		if a.bools[flag] {
			return 0, false, fmt.Errorf("--%s needs a whole number", flag)
		}
		return 0, false, nil
	}
	v := strings.TrimSpace(vs[len(vs)-1])
	if v == "" {
		return 0, false, fmt.Errorf("--%s needs a whole number", flag)
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false, fmt.Errorf("--%s must be a whole number, got %q", flag, vs[len(vs)-1])
	}
	return n, true, nil
}

func expires(v string) interface{} {
	if v == "" {
		return nil
	}
	if v == "none" || v == "never" {
		return nil
	}
	if len(v) == 10 {
		return v + "T23:59:59Z"
	}
	return v
}

func q(params map[string]string) string {
	vals := url.Values{}
	for k, v := range params {
		if v != "" {
			vals.Set(k, v)
		}
	}
	if len(vals) == 0 {
		return ""
	}
	return "?" + vals.Encode()
}
