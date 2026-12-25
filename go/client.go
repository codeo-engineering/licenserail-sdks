package licenserail

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options configure a Client. ServerURL, Vendor, Product and PublicKeyPEM are required.
type Options struct {
	// Vendor is your organization ID from the dashboard (ten_...; part of every device identity).
	Vendor           string
	ServerURL        string
	Product          string
	PublicKeyPEM     string
	AppVersion       string
	StorageDir       string
	RefreshOnStartup bool
	Timeout          time.Duration
	// MachineName is the device name sent with activations, checkouts and trials (a name passed to Activate or StartTrial wins).
	MachineName string
	// OmitMachineName stops the fallback to the computer's host name: no device name is sent unless the app passes one
	// (MachineName or the name argument); the dashboard then shows a new device as "Unknown" (a device already registered keeps
	// the name it had).
	OmitMachineName bool
	// ExcludeDiskID leaves the disk identifier out of the device fingerprint: it isn't read (no command runs and no file is
	// read for it) and DiskID is Unavailable. Decide before you ship: excluding the board ID on a device that is already
	// activated (or excluding either one under the strict matching strategy) makes it stop matching (wrong_machine);
	// deactivate first, then activate again. With the disk ID excluded and no board ID (ExcludeBoardID too, or one the device
	// can't read, e.g. Linux without root), the device is identified only by machine ID and host name; if either is missing,
	// activation fails with device_not_identified. No effect when Fingerprint is set.
	ExcludeDiskID bool
	// ExcludeBoardID leaves the board (hardware UUID) identifier out of the device fingerprint: it isn't collected or sent (on
	// macOS the system query that gives the serial number also returns it, and the SDK discards it) and BoardID is
	// Unavailable. Decide before you ship: excluding the board ID on a device that is already activated (or excluding either
	// one under the strict matching strategy) makes it stop matching (wrong_machine); deactivate first, then activate again.
	// With ExcludeDiskID too, the device is identified only by machine ID and host name (see ExcludeDiskID). No effect when
	// Fingerprint is set.
	ExcludeBoardID bool
	// Fingerprint overrides device fingerprinting (tests, custom ids).
	Fingerprint func() Fingerprint
	// Now overrides the clock (tests).
	Now func() time.Time
	// KeyID is the environment's signing key id from the dashboard (public); StartTrial needs it.
	KeyID string
	// VirtualMachine overrides virtual machine detection (nil: detected). Sent with activations, checkouts and trials.
	VirtualMachine *bool
	// DisableVirtualMachineDetection sends no "virtualMachine" at all unless VirtualMachine is set.
	DisableVirtualMachineDetection bool
	// SuppressTestLicenseWarning turns off the warning Check writes to stderr (once per process) for a test license.
	SuppressTestLicenseWarning bool
}

// Result of an activation or deactivation.
type Result struct {
	Success   bool
	ErrorCode string
	Message   string
	// RetryAfterSeconds is the server's Retry-After on a refusal (rate_limited); 0 when it sent none.
	RetryAfterSeconds int
}

// UseResult is the result of Consume: the license's uses so far and its limit.
type UseResult struct {
	Success   bool
	ErrorCode string
	Message   string
	Uses      int
	MaxUses   int
	// RetryAfterSeconds is the server's Retry-After on a refusal (rate_limited); 0 when it sent none.
	RetryAfterSeconds int
}

// ErrorMessages are fallback texts for server error codes (the server's own message is used when it sends one).
var ErrorMessages = map[string]string{
	"license_not_found":           "The license key was not found.",
	"wrong_product":               "This license key is not for this product.",
	"wrong_environment":           "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor.",
	"license_suspended":           "The license has been suspended.",
	"license_expired":             "The license has expired.",
	"license_in_use":              "The license is already in use on another device.",
	"activation_revoked":          "The license was removed from this device.",
	"wrong_machine":               "The license belongs to another device.",
	"invalid_token":               "The license file is invalid. Activate it again.",
	"bad_request":                 "The request was incomplete or invalid.",
	"license_revoked":             "The license has been revoked.",
	"seat_limit_reached":          "The license is already in use on its maximum number of devices.",
	"lease_expired":               "The floating license lease has expired.",
	"tenant_suspended":            "This software can't be licensed right now. Contact your software vendor.",
	"insufficient_balance":        "This software can't be activated right now. Contact your software vendor.",
	"rate_limited":                "Too many requests. Try again later.",
	"device_not_identified":       "This device can't be identified, so a license can't be activated on it.",
	"host_user_limit_exceeded":    "This installation has more users than the license allows. Contact your software vendor.",
	"trial_unavailable":           "This software has no trial. Contact your software vendor.",
	"trial_host_unverified":       "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor.",
	"ip_blocked":                  "Requests from this network are blocked.",
	"deactivation_limit_reached":  "This license can't be removed from more devices. Contact your software vendor.",
	"device_banned":               "This device is not allowed to use the license.",
	"license_locked":              "The license is locked after too many activation attempts. Contact your software vendor.",
	"clock_offset":                "This device's date or time is wrong. Correct it and try again.",
	"app_version_not_allowed":     "This license doesn't cover this version of the app.",
	"location_not_allowed":        "The license can't be used from this location or network.",
	"portal_disabled":             "The customer portal is turned off. Contact your software vendor.",
	"borrow_not_allowed":          "This license can't be borrowed for offline use.",
	"seat_cooling_down":           "A seat was released recently. Try again in a few minutes.",
	"use_limit_reached":           "All uses of this license are used up.",
	"virtual_machine_not_allowed": "The license can't be used on a virtual machine.",
	"trial_ended":                 "The trial has ended.",
	"network":                     "Could not connect to the license server.",
	"no_license":                  "There is no license on this device.",
}

// ErrorMessage returns serverMessage, or the fallback text for code.
func ErrorMessage(code, serverMessage string) string {
	if serverMessage != "" {
		return serverMessage
	}
	if m, ok := ErrorMessages[code]; ok {
		return m
	}
	return "Server error."
}

// CheckResult is the current state.
type CheckResult struct {
	Status  Status
	License *Payload
}

// Valid reports whether the license may be used.
func (r CheckResult) Valid() bool { return r.Status == Valid }

// Client licenses a vendor's app. It needs only the public key; never ship an API key.
type Client struct {
	opts  Options
	key   *ecdsa.PublicKey
	http  *http.Client
	dir   string
	once  sync.Once
	fp    Fingerprint
	mu    sync.Mutex
	stop  chan struct{}
	probe *vmProbe
	// expiredToken is the token the server last refused with license_expired: kept, but Expired until a fresh token replaces it.
	// expiredAt is when that answer came (c.now()).
	expiredToken string
	expiredAt    time.Time
	// lastErrorCode is why the last refresh failed: "network" when the server couldn't be reached, else the server's code;
	// "" after a successful refresh.
	lastErrorCode string
	// LastServerMessage explains why a license was removed by the server.
	LastServerMessage string
}

// NewClient validates the options and loads the public key.
func NewClient(o Options) (*Client, error) {
	if o.ServerURL == "" || o.Vendor == "" || o.Product == "" || o.PublicKeyPEM == "" {
		return nil, errors.New("licenserail: ServerURL, Vendor, Product and PublicKeyPEM are required")
	}
	key, err := ParsePublicKey(o.PublicKeyPEM)
	if err != nil {
		return nil, err
	}
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	dir := o.StorageDir
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			base = os.TempDir()
		}
		dir = filepath.Join(base, "licenserail", o.Product)
	}
	// The virtual machine probe is not started here (never at app start): see WarmUpVirtualMachineDetection.
	return &Client{opts: o, key: key, http: &http.Client{Timeout: o.Timeout}, dir: dir, probe: processProbe}, nil
}

func (c *Client) now() time.Time {
	if c.opts.Now != nil {
		return c.opts.Now()
	}
	return time.Now()
}

func (c *Client) fingerprint() Fingerprint {
	c.once.Do(func() {
		if c.opts.Fingerprint != nil {
			c.fp = c.opts.Fingerprint()
		} else {
			c.fp = CollectFingerprintWith(c.opts.Vendor, c.opts.Product, FingerprintOptions{ExcludeDiskID: c.opts.ExcludeDiskID, ExcludeBoardID: c.opts.ExcludeBoardID})
		}
	})
	return c.fp
}

// VirtualMachine reports whether this device is a virtual machine or container, as sent with activations and trials
// (nil: not sent). The probe runs once per process in the background; this starts it if needed and waits for it at most
// 5 seconds (nil when it hasn't finished by then). Activate and StartTrial call it, holding no lock.
func (c *Client) VirtualMachine() *bool {
	if c.opts.VirtualMachine != nil {
		return c.opts.VirtualMachine
	}
	if c.opts.DisableVirtualMachineDetection {
		return nil
	}
	return c.probe.wait(vmProbeTimeout)
}

// WarmUpVirtualMachineDetection starts virtual machine detection in the background now and returns at once. NewClient never
// starts it; without this call it starts at the first Activate (or floating checkout) or StartTrial, which then wait for it
// (at most 5 seconds). Call it when the app is about to ask for a key or start a trial. Once per process; it does nothing when
// detection is disabled or Options.VirtualMachine fixes the answer.
func (c *Client) WarmUpVirtualMachineDetection() {
	if c.opts.VirtualMachine == nil && !c.opts.DisableVirtualMachineDetection {
		c.probe.start()
	}
}

func (c *Client) clientTime() string { return c.now().UTC().Format("2006-01-02T15:04:05.000Z") }

// publicKeyText is the public key in base64: with it the server refuses a key of the other environment (Test or Live) before it
// takes a seat.
func publicKeyText(pemText string) string {
	block, _ := pem.Decode([]byte(pemText)) // NewClient has parsed it already
	if block == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}

// addDeviceFacts adds virtualMachine (when known) and clientTime to an activation, checkout or trial body.
func (c *Client) addDeviceFacts(body map[string]interface{}) {
	if vm := c.VirtualMachine(); vm != nil {
		body["virtualMachine"] = *vm
	}
	body["clientTime"] = c.clientTime()
}

// machineName is the device name to send: the argument, else Options.MachineName, else the host name unless OmitMachineName
// is set ("": none).
func (c *Client) machineName(name string) string {
	if name == "" {
		name = c.opts.MachineName
	}
	if name == "" && !c.opts.OmitMachineName {
		name, _ = os.Hostname()
	}
	return name
}

// License returns the current license payload, or nil.
func (c *Client) License() *Payload { return VerifyToken(c.read("license.lic"), c.key) }

// EvaluateLocal evaluates offline only.
func (c *Client) EvaluateLocal() CheckResult {
	token := c.read("license.lic")
	if token == "" {
		return CheckResult{Status: Missing}
	}
	p := VerifyToken(token, c.key)
	last := decodeHistory(c.read("license.seen"), c.opts.Vendor, c.opts.Product, c.fingerprint())
	now := c.now()
	s := EvaluateApp(p, c.opts.Product, c.fingerprint(), now, last, c.opts.AppVersion)
	c.mu.Lock()
	if c.expiredToken == "" {
		if at, ok := c.storedExpiredAnswer(token); ok { // refused as expired before this process started
			c.expiredToken, c.expiredAt = token, at
		}
	}
	refusedAsExpired := token == c.expiredToken
	c.mu.Unlock()
	if s == Valid && refusedAsExpired { // the server said license_expired: valid only after a renewal
		s = Expired
	}
	if (s == Valid || s == Expired || s == OfflineTooLong) && (last == nil || now.After(*last)) {
		c.write("license.seen", encodeHistory(now, c.opts.Vendor, c.opts.Product, c.fingerprint()))
	}
	return CheckResult{Status: s, License: p}
}

// Check evaluates offline and refreshes online when due or when only the server can clear the state. Call it on startup.
func (c *Client) Check(ctx context.Context) CheckResult {
	r := c.EvaluateLocal()
	if r.License != nil && r.License.Trial {
		return r // a keyless trial is never refreshed: it is valid until it expires
	}
	if r.Status == Expired && c.recentlyRefusedAsExpired() {
		return r // the server said license_expired less than expiredRetry ago: asked again after that
	}
	due := r.Valid() && (c.opts.RefreshOnStartup || !c.now().Before(r.License.RefreshAfter))
	switch r.Status {
	case Expired, Suspended, OfflineTooLong, ClockTampered, Unverified, AppVersionNotAllowed:
		due = true
	}
	if due {
		var anomalies []string
		if r.Status == ClockTampered {
			anomalies = []string{"clock_rollback"}
		} else if r.Status == Unverified {
			anomalies = []string{"history_missing"}
		}
		_ = c.Refresh(ctx, anomalies)
		r = c.EvaluateLocal()
	}
	if r.License != nil && r.License.Test && !c.opts.SuppressTestLicenseWarning {
		testLicenseWarning.Do(func() { fmt.Fprintln(os.Stderr, "[licenserail] Test license: not for production use.") })
	}
	return r
}

// testLicenseWarning makes the test license warning appear once per process.
var testLicenseWarning sync.Once

// LastErrorCode says why the last refresh (also the one Check makes) failed: "network" when the license server couldn't be
// reached, otherwise the server's code (e.g. license_expired, clock_offset). "" after a successful refresh. Check's result
// itself stays the offline evaluation.
func (c *Client) LastErrorCode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErrorCode
}

func (c *Client) setLastErrorCode(code string) {
	c.mu.Lock()
	c.lastErrorCode = code
	c.mu.Unlock()
}

// Activate activates licenseKey on this device (a floating license is checked out and kept alive with heartbeats).
func (c *Client) Activate(ctx context.Context, licenseKey, machineName string) Result {
	licenseKey = strings.TrimSpace(licenseKey)
	if licenseKey == "" {
		return Result{ErrorCode: "bad_request", Message: "Enter the license key."}
	}
	if fp := c.fingerprint(); !fp.Matches(fp) { // would only use up a seat
		return Result{ErrorCode: "device_not_identified", Message: ErrorMessages["device_not_identified"]}
	}
	body := map[string]interface{}{"licenseKey": licenseKey, "product": c.opts.Product, "fingerprint": c.fingerprint(),
		"appVersion": c.opts.AppVersion}
	if name := c.machineName(machineName); name != "" { // no name: left out
		body["machineName"] = name
	}
	c.addDeviceFacts(body)
	body["publicKey"] = publicKeyText(c.opts.PublicKeyPEM)
	resp, err := c.post(ctx, "/api/client/v2/activate", body)
	if err == nil && !resp.ok && resp.Code == "bad_request" && strings.Contains(strings.ToLower(resp.Message), "floating") {
		resp, err = c.post(ctx, "/api/client/v2/floating/checkout", body)
	}
	if err != nil {
		return Result{ErrorCode: "network", Message: ErrorMessages["network"]}
	}
	return c.accept(resp, "The license has been activated.")
}

// StartTrial starts (or gets back) this device's keyless trial (Options.KeyID is required). The trial token is stored and
// checked like a license (Kind "trial", Trial true) and is never refreshed.
func (c *Client) StartTrial(ctx context.Context, machineName string) Result {
	if c.opts.KeyID == "" {
		return Result{ErrorCode: "bad_request", Message: "Options.KeyID is required to start a trial."}
	}
	if fp := c.fingerprint(); !fp.Matches(fp) {
		return Result{ErrorCode: "device_not_identified", Message: ErrorMessages["device_not_identified"]}
	}
	body := map[string]interface{}{"keyId": c.opts.KeyID, "product": c.opts.Product, "fingerprint": c.fingerprint(),
		"appVersion": c.opts.AppVersion}
	if name := c.machineName(machineName); name != "" { // no name: left out
		body["machineName"] = name
	}
	c.addDeviceFacts(body)
	resp, err := c.post(ctx, "/api/client/v2/trial", body)
	if err != nil {
		return Result{ErrorCode: "network", Message: ErrorMessages["network"]}
	}
	return c.accept(resp, "The trial has started.")
}

// Borrow keeps this device's floating seat for offline use for hours (up to the license's limit) and stores the new token.
func (c *Client) Borrow(ctx context.Context, hours int) Result {
	token := c.read("license.lic")
	if token == "" {
		return Result{ErrorCode: "no_license", Message: ErrorMessages["no_license"]}
	}
	p := VerifyToken(token, c.key)
	if p != nil && p.Trial { // a keyless trial isn't an activation: the server would refuse its token with a revoking code
		return Result{ErrorCode: "bad_request", Message: "A trial can't be borrowed."}
	}
	if p == nil || !p.Floating {
		return Result{ErrorCode: "borrow_not_allowed", Message: ErrorMessages["borrow_not_allowed"]}
	}
	if hours < 1 { // the server enforces the license's maximum
		return Result{ErrorCode: "bad_request", Message: "Borrow for at least one hour."}
	}
	resp, err := c.post(ctx, "/api/client/v2/floating/borrow", map[string]interface{}{"token": token, "fingerprint": c.fingerprint(),
		"hours": hours, "appVersion": c.opts.AppVersion, "clientTime": c.clientTime()})
	if err != nil {
		return Result{ErrorCode: "network", Message: ErrorMessages["network"]}
	}
	if !resp.ok {
		c.forgetIfRevoked(resp, token)
		return Result{ErrorCode: resp.Code, Message: ErrorMessage(resp.Code, resp.Message), RetryAfterSeconds: resp.retryAfter}
	}
	if !c.saveIfValid(resp.Token) {
		return Result{ErrorCode: "invalid_token", Message: "The server returned an invalid license."}
	}
	return Result{Success: true, Message: "The license is borrowed for offline use."}
}

// ReturnBorrow gives a floating license's seat back early (borrowed or not). On a node-locked license or a keyless trial it
// returns "borrow_not_allowed" without a request, so it can never use up a deactivation. No license: success.
func (c *Client) ReturnBorrow(ctx context.Context) Result {
	token := c.read("license.lic")
	if token == "" {
		return Result{Success: true, Message: "There is no license on this device."}
	}
	if p := VerifyToken(token, c.key); p == nil || p.Trial || !p.Floating {
		return Result{ErrorCode: "borrow_not_allowed", Message: ErrorMessages["borrow_not_allowed"]}
	}
	return c.Deactivate(ctx)
}

// Consume records count uses of a license with a use limit. ErrorCode "use_limit_reached" when they're used up.
func (c *Client) Consume(ctx context.Context, count int) UseResult {
	token := c.read("license.lic")
	if token == "" {
		return UseResult{ErrorCode: "no_license", Message: ErrorMessages["no_license"]}
	}
	if p := VerifyToken(token, c.key); p != nil && p.Trial { // never sent: the server would refuse it with a revoking code
		return UseResult{ErrorCode: "bad_request", Message: "A trial has no uses to record."}
	}
	if count < 1 {
		return UseResult{ErrorCode: "bad_request", Message: "count must be at least 1."}
	}
	resp, err := c.post(ctx, "/api/client/v2/use", map[string]interface{}{"token": token, "fingerprint": c.fingerprint(), "count": count})
	if err != nil {
		return UseResult{ErrorCode: "network", Message: ErrorMessages["network"]}
	}
	if !resp.ok {
		c.forgetIfRevoked(resp, token)
		return UseResult{ErrorCode: resp.Code, Message: ErrorMessage(resp.Code, resp.Message), RetryAfterSeconds: resp.retryAfter}
	}
	r := UseResult{Success: true, Message: "The use has been recorded."}
	if resp.Uses != nil {
		r.Uses = *resp.Uses
	}
	if resp.MaxUses != nil {
		r.MaxUses = *resp.MaxUses
	}
	return r
}

func (c *Client) accept(resp serverResponse, success string) Result {
	if !resp.ok {
		return Result{ErrorCode: resp.Code, Message: ErrorMessage(resp.Code, resp.Message), RetryAfterSeconds: resp.retryAfter}
	}
	if !c.saveIfValid(resp.Token) {
		return Result{ErrorCode: "invalid_token", Message: "The server returned an invalid license."}
	}
	r := c.EvaluateLocal()
	if r.License != nil && r.License.Floating {
		c.startHeartbeat()
	}
	if !r.Valid() {
		return Result{ErrorCode: string(r.Status), Message: string(r.Status)}
	}
	return Result{Success: true, Message: success}
}

// expiredRetry is how long Check waits after a license_expired answer before asking the server again (Refresh and Activate
// always ask).
const expiredRetry = time.Hour

// recentlyRefusedAsExpired reports whether the stored token got license_expired less than expiredRetry ago.
func (c *Client) recentlyRefusedAsExpired() bool {
	token := c.read("license.lic")
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	return token != "" && token == c.expiredToken && now.Sub(c.expiredAt) < expiredRetry
}

// forgetIfRevoked deletes the local license on a revoking code or lease_expired (the one rule of Refresh, Consume and Borrow).
// license_expired keeps it (the device stays activated on the server) but marks token Expired, so the app is told and the next
// Check refreshes again (at most once per expiredRetry); a renewal is picked up by that refresh without entering the key.
func (c *Client) forgetIfRevoked(resp serverResponse, token string) {
	if RevokingCodes[resp.Code] || resp.Code == "lease_expired" {
		c.remove("license.lic")
		c.remove("license.expired")
		c.LastServerMessage = resp.Message
	} else if resp.Code == "license_expired" {
		now := c.now()
		c.mu.Lock()
		c.expiredToken, c.expiredAt = token, now
		c.mu.Unlock()
		c.LastServerMessage = resp.Message
		// Kept next to the license, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
		b, _ := json.Marshal(map[string]interface{}{"token": tokenHash(token), "at": now.Unix()})
		c.write("license.expired", string(b))
	}
}

// storedExpiredAnswer returns when the stored token was refused with license_expired, from license.expired; false for another
// token or an unreadable record.
func (c *Client) storedExpiredAnswer(token string) (time.Time, bool) {
	var d struct {
		Token string `json:"token"`
		At    *int64 `json:"at"`
	}
	if json.Unmarshal([]byte(c.read("license.expired")), &d) != nil || d.At == nil || d.Token != tokenHash(token) {
		return time.Time{}, false
	}
	return time.Unix(*d.At, 0), true
}

func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Deactivate removes the license from this device and frees its seat (floating: releases the lease).
func (c *Client) Deactivate(ctx context.Context) Result {
	c.stopHeartbeat()
	token := c.read("license.lic")
	if token == "" {
		return Result{Success: true, Message: "There is no license on this device."}
	}
	path := "/api/client/v2/deactivate"
	if p := VerifyToken(token, c.key); p != nil && p.Trial {
		c.remove("license.lic") // a keyless trial has no seat to free
		c.remove("license.expired")
		return Result{Success: true, Message: "The license has been removed from this device."}
	} else if p != nil && p.Floating {
		path = "/api/client/v2/floating/release"
	}
	resp, err := c.post(ctx, path, map[string]interface{}{"token": token, "fingerprint": c.fingerprint()})
	if err != nil {
		return Result{ErrorCode: "network", Message: "Removing the license needs an internet connection."}
	}
	if !resp.ok && !RevokingCodes[resp.Code] {
		return Result{ErrorCode: resp.Code, Message: ErrorMessage(resp.Code, resp.Message), RetryAfterSeconds: resp.retryAfter}
	}
	c.remove("license.lic")
	c.remove("license.expired")
	if !resp.ok && resp.Code == "wrong_machine" {
		return Result{ErrorCode: resp.Code, Message: resp.Message}
	}
	return Result{Success: true, Message: "The license has been removed from this device."}
}

// Refresh asks the server for a fresh token now (floating licenses: a heartbeat). A keyless trial is returned as it is,
// without a request.
func (c *Client) Refresh(ctx context.Context, anomalies []string) error {
	token := c.read("license.lic")
	if token == "" {
		return nil
	}
	path := "/api/client/v2/refresh"
	if p := VerifyToken(token, c.key); p != nil && p.Trial {
		return nil // a keyless trial is never refreshed: the server would refuse its token with invalid_token, a revoking code
	} else if p != nil && p.Floating {
		path = "/api/client/v2/floating/heartbeat"
	}
	resp, err := c.post(ctx, path, map[string]interface{}{"token": token, "fingerprint": c.fingerprint(),
		"appVersion": c.opts.AppVersion, "anomalies": anomalies, "clientTime": c.clientTime()})
	if err != nil {
		c.setLastErrorCode("network")
		return err
	}
	if resp.ok {
		if c.saveIfValid(resp.Token) {
			// A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear
			// an older message once the license is fine again (it stayed after a successful refresh).
			if p := VerifyToken(resp.Token, c.key); p != nil && p.Suspended {
				c.setLastErrorCode("license_suspended")
				c.LastServerMessage = ErrorMessage("license_suspended", "")
			} else {
				c.setLastErrorCode("")
				c.LastServerMessage = ""
			}
		} else {
			c.setLastErrorCode("invalid_token")
		}
	} else {
		code := resp.Code
		if code == "" {
			code = "network" // no code: not the license server's answer (a proxy, a captive portal)
		}
		c.setLastErrorCode(code)
		c.forgetIfRevoked(resp, token)
	}
	return nil
}

func (c *Client) startHeartbeat() {
	c.stopHeartbeat()
	p := c.License()
	if p == nil || !p.Floating {
		return
	}
	interval := p.OfflineUntil.Sub(p.IssuedAt) / 2
	if interval < 30*time.Second {
		interval = 30 * time.Second
	}
	c.mu.Lock()
	c.stop = make(chan struct{})
	stop := c.stop
	c.mu.Unlock()
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				_ = c.Refresh(context.Background(), nil)
			case <-stop:
				return
			}
		}
	}()
}

func (c *Client) stopHeartbeat() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
}

type serverResponse struct {
	ok         bool
	retryAfter int
	Token      string `json:"token"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Uses       *int   `json:"uses"`
	MaxUses    *int   `json:"maxUses"`
}

func (c *Client) post(ctx context.Context, path string, body interface{}) (serverResponse, error) {
	data, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.opts.ServerURL, "/")+path, bytes.NewReader(data))
	if err != nil {
		return serverResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return serverResponse{}, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var r serverResponse
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &r); err != nil {
			return serverResponse{}, err
		}
	}
	r.ok = res.StatusCode < 400
	if !r.ok {
		r.retryAfter = retryAfterSeconds(res.Header.Get("Retry-After"))
	}
	if !r.ok && r.Message == "" {
		if m, ok := ErrorMessages[r.Code]; ok {
			r.Message = m
		} else {
			r.Message = fmt.Sprintf("Server error (%d).", res.StatusCode)
		}
	}
	return r, nil
}

func (c *Client) saveIfValid(token string) bool {
	p := VerifyToken(token, c.key)
	if p == nil || !strings.EqualFold(p.Product, c.opts.Product) {
		return false
	}
	c.write("license.lic", token)
	c.write("license.seen", encodeHistory(c.now(), c.opts.Vendor, c.opts.Product, c.fingerprint()))
	return true
}

func (c *Client) read(name string) string {
	b, err := os.ReadFile(filepath.Join(c.dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// write keeps the files readable by this user only (the license key is in them): a new file (0600) moved into place, so an
// existing file's wider mode, or a link planted under its name, is replaced rather than followed.
func (c *Client) write(name, value string) {
	_ = os.MkdirAll(c.dir, 0o700)
	f, err := os.CreateTemp(c.dir, name+".*.tmp")
	if err != nil {
		return
	}
	_, werr := f.WriteString(value)
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Rename(f.Name(), filepath.Join(c.dir, name)) != nil {
		_ = os.Remove(f.Name())
	}
}

func (c *Client) remove(name string) { _ = os.Remove(filepath.Join(c.dir, name)) }

// retryAfterSeconds reads a Retry-After header given in seconds (the form the server sends); 0 when absent or not a number.
func retryAfterSeconds(h string) int {
	n, err := strconv.Atoi(strings.TrimSpace(h))
	if err != nil || n < 0 {
		return 0
	}
	return n
}
