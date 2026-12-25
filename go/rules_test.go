package licenserail

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	testFP  = Fingerprint{MachineID: "m", DiskID: "d", HostName: "h", BoardID: "b", OS: "windows"}
)

func testPayload(edit func(*Payload)) *Payload {
	p := &Payload{LicenseID: "l", ActivationID: "a", LicenseKey: "K", Product: "app", Customer: "C", Kind: "full",
		IssuedAt: testNow.Add(-24 * time.Hour), RefreshAfter: testNow.Add(9 * 24 * time.Hour), OfflineUntil: testNow.Add(19 * 24 * time.Hour),
		Fingerprint: testFP}
	if edit != nil {
		edit(p)
	}
	return p
}

func TestDetectionParsing(t *testing.T) {
	vms := [][2]string{{"VMware, Inc.", "VMware Virtual Platform"}, {"innotek GmbH", "VirtualBox"}, {"QEMU", "Standard PC (Q35 + ICH9, 2009)"},
		{"Red Hat", "KVM"}, {"Xen", "HVM domU"}, {"Parallels Software International Inc.", "Parallels Virtual Platform"},
		{"Microsoft Corporation", "Virtual Machine"}, {"QEMU", "KVM Virtual Machine"}, {"BHYVE", "BHYVE"}, {"Bochs", "Bochs"},
		{"vmware, inc.", "vmware7,1"}}
	for _, v := range vms {
		if !IsVMVendor(v[0], v[1]) {
			t.Errorf("%v: want VM", v)
		}
	}
	notVMs := [][2]string{{"Dell Inc.", "XPS 15 9530"}, {"Microsoft Corporation", "Surface Laptop 5"}, {"LENOVO", "20XW"}, {"", ""},
		// Hyper-V / VBS hosts report their real hardware; cloud vendors also sell bare metal
		{"Microsoft Corporation", "Surface Pro 9"}, {"ASUSTeK COMPUTER INC.", "ROG Strix"}, {"Amazon EC2", "m5.metal"},
		{"Google", "Google Compute Engine"}, {"DigitalOcean", "Droplet"}, {"Hetzner", "AX41"}, {"Contoso", "Virtual Machine"},
		{"Xenon Systems", "Kvmark 3"}, {"Fooqemu", "parallelsx"}}
	for _, v := range notVMs {
		if IsVMVendor(v[0], v[1]) {
			t.Errorf("%v: want not VM", v)
		}
	}
	if m, mod := ParseWindowsSystem("\r\nMicrosoft Corporation|Virtual Machine\r\n"); m != "Microsoft Corporation" || mod != "Virtual Machine" {
		t.Errorf("windows output: %q %q", m, mod)
	}
	if !CPUInfoHasHypervisor("processor\t: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n") || CPUInfoHasHypervisor("flags\t: fpu vme\nmodel name\t: hypervisor-free\n") {
		t.Error("cpuinfo")
	}
	if !CgroupIsContainer("12:pids:/docker/3f2a\n") || !CgroupIsContainer("0::/kubepods/pod1") || CgroupIsContainer("0::/init.scope\n") {
		t.Error("cgroup")
	}
	if !CgroupIsContainer("0::/system.slice/containerd.service") || !CgroupIsContainer("0::/lxc.payload.c1") {
		t.Error("cgroup runtimes")
	}
	if !SysctlIsVM("1\n") || SysctlIsVM("0\n") || SysctlIsVM("") {
		t.Error("sysctl")
	}
}

func TestDetectionLinuxAndWSL(t *testing.T) {
	if !IsWSL("5.15.153.1-microsoft-standard-WSL2\n") || !IsWSL("4.4.0-19041-Microsoft") || IsWSL("6.8.0-45-generic") || IsWSL("") {
		t.Error("IsWSL")
	}
	wslCPU := "flags\t\t: fpu vme hypervisor\n"
	generic := "6.8.0-45-generic"
	cases := []struct {
		name                                    string
		osrelease                               string
		containerFile                           bool
		cgroup, sysVendor, productName, cpuinfo string
		want                                    bool
	}{
		// WSL2 sets the hypervisor flag, but WSL itself is not reported as virtual; a container on it (Docker Desktop) is
		{"wsl2", "5.15.153.1-microsoft-standard-WSL2", false, "0::/", "", "", wslCPU, false},
		{"container on wsl2 (marker file)", "5.15.153.1-microsoft-standard-WSL2", true, "0::/", "", "", wslCPU, true},
		{"container on wsl2 (cgroup)", "5.15.153.1-microsoft-standard-WSL2", false, "0::/docker/1", "", "", wslCPU, true},
		{"qemu guest", generic, false, "0::/init.scope", "QEMU", "Standard PC", "", true},
		{"hypervisor flag", generic, false, "0::/", "", "", wslCPU, true},
		{"container file", generic, true, "0::/", "", "", "", true},
		{"kubernetes", generic, false, "0::/kubepods/besteffort/pod1", "", "", "", true},
		{"bare metal", generic, false, "0::/init.scope", "Dell Inc.", "PowerEdge R650", "flags\t: fpu vme\n", false},
		{"cloud bare metal", "", false, "", "Amazon EC2", "m5.metal", "", false},
	}
	for _, c := range cases {
		if got := LinuxIsVirtual(c.osrelease, c.containerFile, c.cgroup, c.sysVendor, c.productName, c.cpuinfo); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"1.10.2", "1.9", 1}, {"2.0", "2.0.0", 0}, {"2.0-beta", "2.0", 0}, {"1.2", "1.2.1", -1}, {"v3", "2.9", 1}}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if IsVersion("beta") || IsVersion("") || !IsVersion("1.0") {
		t.Error("IsVersion")
	}
	// trimming is Unicode whitespace; the 50 limit counts UTF-16 code units of the trimmed text
	emoji := func(n int) string { return "1" + strings.Repeat("\U0001F600", n) }
	for v, want := range map[string]bool{"\u00a02.0\u00a0": true, "\u30001.0\u2003": true, "\t3.1\n": true, "\u00a0\u00a0": false,
		emoji(24): true, emoji(25): false, strings.Repeat("1", 50): true, " " + strings.Repeat("1", 50) + "\u00a0": true,
		strings.Repeat("1", 51): false, "1" + strings.Repeat("\u00e9", 49): true, "1" + strings.Repeat("\u00e9", 50): false} {
		if IsVersion(v) != want {
			t.Errorf("IsVersion(%q): want %v", v, want)
		}
	}
	if CompareVersions("\u00a0v2.1\u00a0", "2.1") != 0 {
		t.Error("compare trims NBSP")
	}
}

func TestEvaluateRules(t *testing.T) {
	p := testPayload(func(p *Payload) { p.MaxAppVersion = "2.3" })
	for v, want := range map[string]Status{"2.3.0": Valid, "2.2.9": Valid, "2.4": AppVersionNotAllowed, "": Valid} {
		if got := EvaluateApp(p, "app", testFP, testNow, &testNow, v); got != want {
			t.Errorf("app %q: %s, want %s", v, got, want)
		}
	}
	moved := Fingerprint{MachineID: "m", DiskID: "d", HostName: "other", BoardID: "b", OS: "windows"}
	if Evaluate(testPayload(nil), "app", moved, testNow, &testNow) != Valid {
		t.Error("default matching")
	}
	if Evaluate(testPayload(func(p *Payload) { p.Matching = "strict" }), "app", moved, testNow, &testNow) != WrongMachine {
		t.Error("strict matching")
	}
	ended := testNow.Add(-30 * 24 * time.Hour)
	shown := testPayload(func(p *Payload) { p.Expired, p.LicenseExpiresAt = true, &ended })
	if Evaluate(shown, "app", testFP, testNow, &testNow) != Valid {
		t.Error("licenseExpiresAt is never enforced")
	}
	expired := testPayload(func(p *Payload) { p.Expired = true })
	if Evaluate(expired, "app", testFP, testNow, &testNow) != Valid || !expired.Expired {
		t.Error("expired: true stays valid")
	}
	end := testNow.Add(4 * 24 * time.Hour)
	grace := testPayload(func(p *Payload) { p.ExpiresAt, p.GraceUntil = &end, &end })
	if Evaluate(grace, "app", testFP, testNow, &testNow) != Valid || !grace.InGrace() {
		t.Error("grace")
	}
	if Evaluate(grace, "app", testFP, end, &testNow) != Expired {
		t.Error("after grace")
	}
}

func TestPayloadFields(t *testing.T) {
	raw := `{"licenseId":"l","activationId":"a","licenseKey":"","product":"app","customer":"C","kind":"trial","trial":true,
		"issuedAt":"2026-11-30T12:00:00Z","refreshAfter":"2026-12-10T12:00:00Z","offlineUntil":"2026-12-20T12:00:00Z",
		"fingerprint":{"machineId":"m","diskId":"d","hostName":"h","boardId":"b"},"matching":"loose","maxAppVersion":"2.0",
		"expired":true,"graceUntil":"2026-12-05T00:00:00Z","borrowedUntil":"2026-12-03T00:00:00Z","maxUses":10,"uses":4,"overage":true,
		"licenseExpiresAt":"2026-12-02T00:00:00Z"}`
	var p Payload
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	keyed := Payload{Kind: "trial"}
	if keyed.IsTrial() {
		t.Error("a keyed license of kind trial is an ordinary license")
	}
	if !p.IsTrial() || p.Matching != "loose" || p.MaxAppVersion != "2.0" || !p.Expired || !p.InGrace() || !p.IsBorrowed() ||
		*p.MaxUses != 10 || *p.Uses != 4 || !p.Overage || p.LicenseExpiresAt == nil ||
		!p.LicenseExpiresAt.Equal(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)) || p.ExpiresAt != nil {
		t.Errorf("payload: %+v", p)
	}
	var perpetual Payload
	_ = json.Unmarshal([]byte(`{"product":"app","licenseExpiresAt":null}`), &perpetual)
	if perpetual.LicenseExpiresAt != nil {
		t.Error("null licenseExpiresAt = perpetual")
	}
}

// ------------------------------------------------------------------ requests against a local server

type mockServer struct {
	*httptest.Server
	mu        sync.Mutex
	requests  []map[string]interface{}
	paths     []string
	responses map[string]struct {
		status int
		body   interface{}
	}
}

func newMockServer(t *testing.T) *mockServer {
	m := &mockServer{responses: map[string]struct {
		status int
		body   interface{}
	}{}}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]interface{}
		_ = json.Unmarshal(raw, &body)
		m.mu.Lock()
		m.requests = append(m.requests, body)
		m.paths = append(m.paths, r.URL.Path)
		res, ok := m.responses[r.URL.Path]
		m.mu.Unlock()
		if !ok {
			res.status, res.body = 500, map[string]string{"code": "error", "message": "no response"}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.status)
		_ = json.NewEncoder(w).Encode(res.body)
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *mockServer) respond(path string, status int, body interface{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.responses[path] = struct {
		status int
		body   interface{}
	}{status, body}
}

func (m *mockServer) last(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.paths) - 1; i >= 0; i-- {
		if m.paths[i] == path {
			return m.requests[i]
		}
	}
	t.Fatalf("no request to %s", path)
	return nil
}

func (m *mockServer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.paths)
}

type signer struct {
	key *ecdsa.PrivateKey
	pem string
}

func newSigner(t *testing.T) signer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return signer{key, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

func (s signer) sign(t *testing.T, p *Payload) string {
	raw, _ := json.Marshal(p)
	body := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(body))
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return body + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newTestClient(t *testing.T, m *mockServer, s signer, now *time.Time, edit func(*Options)) *Client {
	vm := true
	o := Options{Vendor: "ten_x", ServerURL: m.URL, Product: "app", PublicKeyPEM: s.pem, AppVersion: "1.2.0", StorageDir: t.TempDir(),
		MachineName: "PC", KeyID: "kid_1", VirtualMachine: &vm, Fingerprint: func() Fingerprint { return testFP },
		Now: func() time.Time { return *now }}
	if edit != nil {
		edit(&o)
	}
	c, err := NewClient(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const wantClientTime = "2026-12-01T12:00:00.000Z"

func TestActivateAndCheckoutBodies(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c := newTestClient(t, m, s, &now, nil)
	if r := c.Activate(context.Background(), "K-1", ""); !r.Success {
		t.Fatalf("activate: %+v", r)
	}
	b := m.last(t, "/api/client/v2/activate")
	if b["virtualMachine"] != true || b["clientTime"] != wantClientTime || b["licenseKey"] != "K-1" || b["appVersion"] != "1.2.0" || b["machineName"] != "PC" {
		t.Errorf("activate body: %v", b)
	}
	lines := strings.Split(strings.TrimSpace(s.pem), "\n")
	if want := strings.Join(lines[1:len(lines)-1], ""); b["publicKey"] != want {
		t.Errorf("activate body: publicKey %v, want %s", b["publicKey"], want)
	}

	m2 := newMockServer(t)
	m2.respond("/api/client/v2/activate", 400, map[string]string{"code": "bad_request", "message": "This is a floating license."})
	m2.respond("/api/client/v2/floating/checkout", 409, map[string]string{"code": "seat_cooling_down"})
	c2 := newTestClient(t, m2, s, &now, func(o *Options) { o.VirtualMachine, o.DisableVirtualMachineDetection = nil, true })
	r := c2.Activate(context.Background(), "K-1", "")
	if r.ErrorCode != "seat_cooling_down" || r.Message != ErrorMessages["seat_cooling_down"] {
		t.Errorf("checkout result: %+v", r)
	}
	b = m2.last(t, "/api/client/v2/floating/checkout")
	if _, ok := b["virtualMachine"]; ok || b["clientTime"] != wantClientTime {
		t.Errorf("checkout body: %v", b)
	}
}

func TestStartTrial(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	exp := testNow.Add(14 * 24 * time.Hour)
	trial := testPayload(func(p *Payload) { p.Kind, p.Trial, p.LicenseKey, p.ExpiresAt = "trial", true, "", &exp })
	m.respond("/api/client/v2/trial", 200, map[string]string{"token": s.sign(t, trial)})
	c := newTestClient(t, m, s, &now, nil)
	if r := c.StartTrial(context.Background(), ""); !r.Success {
		t.Fatalf("trial: %+v", r)
	}
	b := m.last(t, "/api/client/v2/trial")
	want := map[string]interface{}{"keyId": "kid_1", "product": "app", "machineName": "PC", "appVersion": "1.2.0", "virtualMachine": true,
		"clientTime": wantClientTime, "fingerprint": map[string]interface{}{"machineId": "m", "diskId": "d", "hostName": "h", "boardId": "b", "os": "windows"}}
	if !reflect.DeepEqual(b, want) {
		t.Errorf("trial body: %v", b)
	}
	r := c.Check(context.Background())
	if !r.Valid() || !r.License.IsTrial() || m.count() != 1 {
		t.Errorf("trial check: %s, requests %d", r.Status, m.count())
	}
	now = exp.Add(time.Hour)
	if r := c.Check(context.Background()); r.Status != Expired || m.count() != 1 {
		t.Errorf("expired trial: %s, requests %d", r.Status, m.count())
	}
	if r := c.Deactivate(context.Background()); !r.Success || m.count() != 1 {
		t.Errorf("trial deactivate: %+v", r)
	}

	noKey := newTestClient(t, m, s, &now, func(o *Options) { o.KeyID = "" })
	if r := noKey.StartTrial(context.Background(), ""); r.ErrorCode != "bad_request" {
		t.Errorf("no key id: %+v", r)
	}
}

func TestRefreshBorrowAndUse(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	token := s.sign(t, testPayload(func(p *Payload) { p.Floating = true }))
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": token})
	c := newTestClient(t, m, s, &now, nil)
	if r := c.Activate(context.Background(), "K-1", ""); !r.Success {
		t.Fatalf("activate: %+v", r)
	}
	c.stopHeartbeat()
	m.respond("/api/client/v2/floating/heartbeat", 403, map[string]string{"code": "clock_offset", "message": "Wrong clock."})
	_ = c.Refresh(context.Background(), nil)
	if b := m.last(t, "/api/client/v2/floating/heartbeat"); b["clientTime"] != wantClientTime {
		t.Errorf("heartbeat body: %v", b)
	}
	if c.License() == nil {
		t.Fatal("clock_offset must keep the license")
	}

	until := testNow.Add(24 * time.Hour)
	borrowed := s.sign(t, testPayload(func(p *Payload) { p.Floating, p.BorrowedUntil = true, &until }))
	m.respond("/api/client/v2/floating/borrow", 200, map[string]string{"token": borrowed})
	if r := c.Borrow(context.Background(), 24); !r.Success {
		t.Fatalf("borrow: %+v", r)
	}
	b := m.last(t, "/api/client/v2/floating/borrow")
	if b["token"] != token || b["hours"] != float64(24) || b["appVersion"] != "1.2.0" || b["clientTime"] != wantClientTime || b["fingerprint"] == nil {
		t.Errorf("borrow body: %v", b)
	}
	if p := c.License(); p == nil || !p.IsBorrowed() {
		t.Error("borrowed token not stored")
	}

	m.respond("/api/client/v2/use", 200, map[string]int{"uses": 3, "maxUses": 5})
	if r := c.Consume(context.Background(), 2); !r.Success || r.Uses != 3 || r.MaxUses != 5 {
		t.Errorf("consume: %+v", r)
	}
	b = m.last(t, "/api/client/v2/use")
	if b["token"] != borrowed || b["count"] != float64(2) || len(b) != 3 {
		t.Errorf("use body: %v", b)
	}
	m.respond("/api/client/v2/use", 403, map[string]string{"code": "use_limit_reached", "message": "All uses of this license are used up."})
	if r := c.Consume(context.Background(), 1); r.Success || r.ErrorCode != "use_limit_reached" || c.License() == nil {
		t.Errorf("use limit: %+v", r)
	}

	m.respond("/api/client/v2/floating/borrow", 403, map[string]string{"code": "borrow_not_allowed"})
	if r := c.Borrow(context.Background(), 8); r.ErrorCode != "borrow_not_allowed" || r.Message != ErrorMessages["borrow_not_allowed"] {
		t.Errorf("borrow refused: %+v", r)
	}
}

func TestLocalRefusals(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	c := newTestClient(t, m, s, &now, nil)
	if r := c.Borrow(context.Background(), 8); r.ErrorCode != "no_license" {
		t.Errorf("borrow without license: %+v", r)
	}
	if r := c.Consume(context.Background(), 1); r.ErrorCode != "no_license" {
		t.Errorf("consume without license: %+v", r)
	}
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c.Activate(context.Background(), "K-1", "")
	if r := c.Borrow(context.Background(), 8); r.ErrorCode != "borrow_not_allowed" {
		t.Errorf("borrow of a non-floating license: %+v", r)
	}

	m2 := newMockServer(t)
	m2.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.Floating = true }))})
	c2 := newTestClient(t, m2, s, &now, nil)
	c2.Activate(context.Background(), "K-1", "")
	c2.stopHeartbeat()
	if r := c2.Borrow(context.Background(), 0); r.ErrorCode != "bad_request" {
		t.Errorf("borrow 0 hours: %+v", r)
	}
	for _, n := range []int{0, -2} {
		if r := c2.Consume(context.Background(), n); r.ErrorCode != "bad_request" {
			t.Errorf("consume %d: %+v", n, r)
		}
	}
	if m.count() != 1 || m2.count() != 1 {
		t.Errorf("local refusals sent requests: %d %d", m.count(), m2.count())
	}
	m2.respond("/api/client/v2/floating/borrow", 403, map[string]string{"code": "borrow_not_allowed"})
	if r := c2.Borrow(context.Background(), 500); r.ErrorCode != "borrow_not_allowed" || c2.License() == nil {
		t.Errorf("the server enforces the maximum and keeps the license: %+v", r)
	}
	m2.respond("/api/client/v2/use", 403, map[string]string{"code": "license_revoked", "message": "Revoked."})
	if r := c2.Consume(context.Background(), 1); r.ErrorCode != "license_revoked" || c2.License() != nil {
		t.Errorf("a revoking code removes the license: %+v", r)
	}
}

func TestTrialRefreshIsLocalAndKeyedTrialIsOrdinary(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/trial", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.Kind, p.Trial, p.LicenseKey = "trial", true, "" }))})
	c := newTestClient(t, m, s, &now, nil)
	if r := c.StartTrial(context.Background(), ""); !r.Success {
		t.Fatalf("trial: %+v", r)
	}
	if err := c.Refresh(context.Background(), nil); err != nil || m.count() != 1 || c.License() == nil {
		t.Errorf("trial refresh: %v, requests %d", err, m.count())
	}

	m2 := newMockServer(t)
	keyed := s.sign(t, testPayload(func(p *Payload) { p.Kind = "trial" }))
	m2.respond("/api/client/v2/activate", 200, map[string]string{"token": keyed})
	m2.respond("/api/client/v2/refresh", 200, map[string]string{"token": keyed})
	m2.respond("/api/client/v2/deactivate", 200, map[string]string{})
	c2 := newTestClient(t, m2, s, &now, nil)
	c2.Activate(context.Background(), "K-1", "")
	_ = c2.Refresh(context.Background(), nil)
	if r := c2.Deactivate(context.Background()); !r.Success || m2.count() != 3 {
		t.Errorf("keyed trial: %+v, requests %d", r, m2.count())
	}
	m2.last(t, "/api/client/v2/refresh")
	m2.last(t, "/api/client/v2/deactivate")
}

func TestRefreshBodyAndNewerApp(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c := newTestClient(t, m, s, &now, nil)
	c.Activate(context.Background(), "K-1", "")
	m.respond("/api/client/v2/refresh", 403, map[string]string{"code": "app_version_not_allowed"})
	_ = c.Refresh(context.Background(), nil)
	if b := m.last(t, "/api/client/v2/refresh"); b["clientTime"] != wantClientTime || b["appVersion"] != "1.2.0" {
		t.Errorf("refresh body: %v", b)
	}

	m2 := newMockServer(t)
	m2.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.MaxAppVersion = "1.1" }))})
	c2 := newTestClient(t, m2, s, &now, nil)
	if r := c2.Activate(context.Background(), "K-1", ""); r.ErrorCode != string(AppVersionNotAllowed) {
		t.Errorf("newer app: %+v", r)
	}
	// T-S1: Check refreshes at once on AppVersionNotAllowed (refreshAfter is not due), and the new cap clears it
	m2.respond("/api/client/v2/refresh", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.MaxAppVersion = "1.2.0" }))})
	if r := c2.Check(context.Background()); r.Status != Valid {
		t.Errorf("check after a newer cap: %v", r.Status)
	}
	m2.last(t, "/api/client/v2/refresh")
}

func TestTrialConsumeAndBorrowAreLocal(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	trial := s.sign(t, testPayload(func(p *Payload) { p.Kind, p.Trial, p.LicenseKey, p.Floating = "trial", true, "", true }))
	m.respond("/api/client/v2/trial", 200, map[string]string{"token": trial})
	m.respond("/api/client/v2/use", 403, map[string]string{"code": "invalid_token"})
	m.respond("/api/client/v2/floating/borrow", 403, map[string]string{"code": "invalid_token"})
	m.respond("/api/client/v2/floating/heartbeat", 403, map[string]string{"code": "invalid_token"})
	c := newTestClient(t, m, s, &now, nil)
	if r := c.StartTrial(context.Background(), ""); !r.Success {
		t.Fatalf("trial: %+v", r)
	}
	c.stopHeartbeat()
	if r := c.Consume(context.Background(), 1); r.ErrorCode != "bad_request" {
		t.Errorf("trial consume: %+v", r)
	}
	if r := c.Borrow(context.Background(), 8); r.ErrorCode != "bad_request" {
		t.Errorf("trial borrow: %+v", r)
	}
	if err := c.Refresh(context.Background(), nil); err != nil {
		t.Errorf("trial refresh: %v", err)
	}
	if c.read("license.lic") != trial || m.count() != 1 {
		t.Errorf("the trial must stay unchanged and nothing sent: requests %d", m.count())
	}
	if runtime.GOOS != "windows" { // the license file: this user only (26007-312)
		if st, err := os.Stat(filepath.Join(c.dir, "license.lic")); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("license.lic mode: %v %v", st, err)
		}
		if tmp, _ := filepath.Glob(filepath.Join(c.dir, "*.tmp")); len(tmp) != 0 {
			t.Errorf("temporary files left: %v", tmp)
		}
	}
}

func TestConsumeAndBorrowForgetOnlyOnRevokingCodes(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.Floating = true }))})
	c := newTestClient(t, m, s, &now, nil)
	c.Activate(context.Background(), "K-1", "")
	c.stopHeartbeat()
	for _, code := range []string{"rate_limited", "clock_offset", "borrow_not_allowed"} {
		m.respond("/api/client/v2/floating/borrow", 403, map[string]string{"code": code})
		m.respond("/api/client/v2/use", 403, map[string]string{"code": code})
		if r := c.Borrow(context.Background(), 8); r.ErrorCode != code || c.License() == nil {
			t.Errorf("borrow %s must keep the license: %+v", code, r)
		}
		if r := c.Consume(context.Background(), 1); r.ErrorCode != code || c.License() == nil {
			t.Errorf("consume %s must keep the license: %+v", code, r)
		}
	}
	m.respond("/api/client/v2/floating/borrow", 403, map[string]string{"code": "activation_revoked"})
	if r := c.Borrow(context.Background(), 8); r.ErrorCode != "activation_revoked" || c.License() != nil {
		t.Errorf("borrow with a revoking code removes the license: %+v", r)
	}
	// lease_expired removes it too (the same rule as Refresh)
	m.respond("/api/client/v2/floating/borrow", 403, map[string]string{"code": "lease_expired"})
	m.respond("/api/client/v2/use", 403, map[string]string{"code": "lease_expired"})
	c.Activate(context.Background(), "K-1", "")
	c.stopHeartbeat()
	if r := c.Borrow(context.Background(), 8); r.ErrorCode != "lease_expired" || c.License() != nil {
		t.Errorf("borrow lease_expired removes the license: %+v", r)
	}
	c.Activate(context.Background(), "K-1", "")
	c.stopHeartbeat()
	if r := c.Consume(context.Background(), 1); r.ErrorCode != "lease_expired" || c.License() != nil {
		t.Errorf("consume lease_expired removes the license: %+v", r)
	}

	// ReturnBorrow releases the borrowed seat
	until := testNow.Add(24 * time.Hour)
	borrowed := s.sign(t, testPayload(func(p *Payload) { p.Floating, p.BorrowedUntil = true, &until }))
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": borrowed})
	m.respond("/api/client/v2/floating/release", 200, map[string]string{})
	c.Activate(context.Background(), "K-1", "")
	c.stopHeartbeat()
	if r := c.ReturnBorrow(context.Background()); !r.Success || c.License() != nil {
		t.Errorf("return borrow: %+v", r)
	}
	if b := m.last(t, "/api/client/v2/floating/release"); b["token"] != borrowed {
		t.Errorf("release body: %v", b)
	}
}

func TestVirtualMachineProbeRunsInBackgroundOnce(t *testing.T) {
	saved, savedTimeout := processProbe, vmProbeTimeout
	t.Cleanup(func() { processProbe, vmProbeTimeout = saved, savedTimeout })
	var calls int32
	release := make(chan struct{})
	processProbe = newVMProbe(func() *bool {
		atomic.AddInt32(&calls, 1)
		<-release
		v := true
		return &v
	})
	vmProbeTimeout = 50 * time.Millisecond

	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 400, map[string]string{"code": "license_not_found"})
	detect := func(o *Options) { o.VirtualMachine = nil }
	c := newTestClient(t, m, s, &now, detect)
	time.Sleep(30 * time.Millisecond)
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("NewClient must not start the probe (never at app start)")
	}
	start := time.Now()
	c.Activate(context.Background(), "K-1", "") // starts it and waits at most the timeout
	if waited := time.Since(start); waited > time.Second {
		t.Errorf("activation waited %v for the probe", waited)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatal("the first activation starts the probe")
	}
	if _, ok := m.last(t, "/api/client/v2/activate")["virtualMachine"]; ok {
		t.Error("an unfinished probe sends no virtualMachine")
	}
	close(release)
	c2 := newTestClient(t, m, s, &now, detect)
	c2.Activate(context.Background(), "K-1", "")
	if b := m.last(t, "/api/client/v2/activate"); b["virtualMachine"] != true {
		t.Errorf("finished probe: %v", b)
	}
	if c.VirtualMachine() == nil || atomic.LoadInt32(&calls) != 1 {
		t.Errorf("the probe runs once per process: %d", calls)
	}
	off := newTestClient(t, m, s, &now, func(o *Options) { o.VirtualMachine, o.DisableVirtualMachineDetection = nil, true })
	if off.VirtualMachine() != nil {
		t.Error("detection disabled")
	}
}

func TestWarmUpVirtualMachineDetection(t *testing.T) {
	saved := processProbe
	t.Cleanup(func() { processProbe = saved })
	var calls int32
	release := make(chan struct{})
	defer close(release)
	processProbe = newVMProbe(func() *bool {
		atomic.AddInt32(&calls, 1)
		<-release
		v := true
		return &v
	})
	m, s, now := newMockServer(t), newSigner(t), testNow
	fixed := newTestClient(t, m, s, &now, nil) // the test client fixes VirtualMachine
	fixed.WarmUpVirtualMachineDetection()
	off := newTestClient(t, m, s, &now, func(o *Options) { o.VirtualMachine, o.DisableVirtualMachineDetection = nil, true })
	off.WarmUpVirtualMachineDetection()
	time.Sleep(30 * time.Millisecond)
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("warm-up must do nothing when the answer is fixed or detection is off")
	}
	c := newTestClient(t, m, s, &now, func(o *Options) { o.VirtualMachine = nil })
	start := time.Now()
	c.WarmUpVirtualMachineDetection()
	c.WarmUpVirtualMachineDetection()
	if waited := time.Since(start); waited > 200*time.Millisecond {
		t.Errorf("warm-up waited %v", waited)
	}
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&calls) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Errorf("warm-up starts the probe once: %d", calls)
	}
}

func TestReturnBorrowOnlyReleasesFloating(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/deactivate", 200, map[string]string{})
	m.respond("/api/client/v2/floating/release", 200, map[string]string{})
	c := newTestClient(t, m, s, &now, nil)
	if r := c.ReturnBorrow(context.Background()); !r.Success || m.count() != 0 {
		t.Errorf("no license: %+v", r)
	}
	nodeLocked := s.sign(t, testPayload(nil))
	trial := s.sign(t, testPayload(func(p *Payload) { p.Kind, p.Trial, p.LicenseKey, p.Floating = "trial", true, "", true }))
	for name, token := range map[string]string{"node-locked": nodeLocked, "trial": trial, "unverified": "abc.def"} {
		c.write("license.lic", token)
		if r := c.ReturnBorrow(context.Background()); r.ErrorCode != "borrow_not_allowed" || c.read("license.lic") != token {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if m.count() != 0 {
		t.Errorf("ReturnBorrow sent %d requests", m.count())
	}
}

// ------------------------------------------------------------------ error codes and messages

func TestErrorMessagesMatchTheSharedTable(t *testing.T) {
	var v struct {
		UnknownMessage string            `json:"unknownMessage"`
		ServerCodes    map[string]string `json:"serverCodes"`
		ClientCodes    map[string]string `json:"clientCodes"`
	}
	load(t, "error-messages.json", &v)
	if len(v.ServerCodes) != 33 {
		t.Fatalf("server codes in the table: %d", len(v.ServerCodes))
	}
	want := map[string]string{}
	for c, m := range v.ServerCodes {
		want[c] = m
	}
	for _, c := range []string{"network", "no_license"} { // the codes this SDK returns by itself
		want[c] = v.ClientCodes[c]
	}
	if !reflect.DeepEqual(ErrorMessages, want) {
		for c, m := range want {
			if ErrorMessages[c] != m {
				t.Errorf("%s: %q, want %q", c, ErrorMessages[c], m)
			}
		}
		for c := range ErrorMessages {
			if _, ok := want[c]; !ok {
				t.Errorf("%s is not in the shared table", c)
			}
		}
	}
	for c, m := range v.ServerCodes {
		if got := ErrorMessage(c, ""); got != m {
			t.Errorf("ErrorMessage(%s) = %q", c, got)
		}
	}
	if ErrorMessage("license_expired", "From the server.") != "From the server." {
		t.Error("the server's message wins")
	}
	if ErrorMessage("something_new", "") != v.UnknownMessage {
		t.Error("unknown code")
	}
}

func TestRefusalFallsBackToTheTableAndCarriesRetryAfter(t *testing.T) {
	s, now := newSigner(t), testNow
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "42")
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"code":"rate_limited"}`))
	}))
	t.Cleanup(srv.Close)
	c := newTestClient(t, &mockServer{Server: srv}, s, &now, nil)
	r := c.Activate(context.Background(), "K-1", "")
	if r.ErrorCode != "rate_limited" || r.Message != ErrorMessages["rate_limited"] || r.RetryAfterSeconds != 42 {
		t.Errorf("rate limited: %+v", r)
	}

	m := newMockServer(t)
	m.respond("/api/client/v2/activate", 403, map[string]string{"code": "host_user_limit_exceeded"})
	c = newTestClient(t, m, s, &now, nil)
	r = c.Activate(context.Background(), "K-1", "")
	if r.ErrorCode != "host_user_limit_exceeded" || r.Message != ErrorMessages["host_user_limit_exceeded"] || r.RetryAfterSeconds != 0 {
		t.Errorf("no Retry-After: %+v", r)
	}
	for h, want := range map[string]int{"": 0, "7": 7, " 3 ": 3, "-1": 0, "Wed, 21 Oct 2026 07:28:00 GMT": 0} {
		if got := retryAfterSeconds(h); got != want {
			t.Errorf("retryAfterSeconds(%q) = %d", h, got)
		}
	}
}

func TestLicenseExpiredKeepsTheLicenseAndARenewalIsPickedUp(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	expires := testNow.Add(24 * time.Hour)
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.ExpiresAt = &expires }))})
	c := newTestClient(t, m, s, &now, nil)
	c.Activate(context.Background(), "K-1", "")
	now = testNow.Add(10 * 24 * time.Hour) // expired offline and due for a refresh
	expired := map[string]string{"code": "license_expired", "message": "The license has expired."}
	m.respond("/api/client/v2/refresh", 403, expired)
	if r := c.Check(context.Background()); r.Status != Expired || r.License == nil || c.License() == nil {
		t.Errorf("license_expired keeps the license, reported Expired: %+v", r)
	}
	m.last(t, "/api/client/v2/refresh")
	if c.LastServerMessage != "The license has expired." {
		t.Errorf("message: %q", c.LastServerMessage)
	}
	// the vendor renews: the next check (after the hour) refreshes again and is valid, without the key
	now = now.Add(expiredRetry)
	later := testNow.Add(400 * 24 * time.Hour)
	m.respond("/api/client/v2/refresh", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) {
		p.IssuedAt, p.ExpiresAt, p.RefreshAfter, p.OfflineUntil = now, &later, now.Add(24*time.Hour), now.Add(30*24*time.Hour)
	}))})
	if r := c.Check(context.Background()); r.Status != Valid || m.count() != 3 {
		t.Errorf("renewal picked up: %+v, %d requests", r, m.count())
	}
}

func TestLicenseExpiredOnALocallyValidTokenIsReportedAndRetried(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c := newTestClient(t, m, s, &now, nil)
	c.Activate(context.Background(), "K-1", "")
	now = testNow.Add(10 * 24 * time.Hour) // refreshAfter has passed; the token itself hasn't expired
	expired := map[string]string{"code": "license_expired", "message": "The license has expired."}
	m.respond("/api/client/v2/refresh", 403, expired)
	if r := c.Check(context.Background()); r.Status != Expired || c.EvaluateLocal().Status != Expired {
		t.Errorf("reported Expired: %+v", r)
	}
	if r := c.Check(context.Background()); r.Status != Expired || m.count() != 2 {
		t.Errorf("within the hour Check doesn't ask again: %+v, %d requests", r, m.count())
	}
	now = now.Add(expiredRetry + time.Minute)
	if r := c.Check(context.Background()); r.Status != Expired || m.count() != 3 {
		t.Errorf("after the hour Check asks again: %+v, %d requests", r, m.count())
	}
	if _ = c.Refresh(context.Background(), nil); m.count() != 4 {
		t.Errorf("an explicit Refresh is never throttled: %d requests", m.count())
	}
	now = now.Add(expiredRetry)
	m.respond("/api/client/v2/refresh", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) {
		p.IssuedAt, p.RefreshAfter, p.OfflineUntil = now, now.Add(24*time.Hour), now.Add(30*24*time.Hour)
	}))})
	if r := c.Check(context.Background()); r.Status != Valid {
		t.Errorf("valid after the renewal: %+v", r)
	}
	// consume keeps it on license_expired too
	m.respond("/api/client/v2/use", 403, expired)
	if r := c.Consume(context.Background(), 1); r.ErrorCode != "license_expired" || c.License() == nil || c.EvaluateLocal().Status != Expired {
		t.Errorf("consume license_expired keeps the license: %+v", r)
	}
}

func TestLicenseExpiredSurvivesARestart(t *testing.T) {
	// The refused token is still locally valid: a restart used to turn it Valid again until refreshAfter.
	m, s, now := newMockServer(t), newSigner(t), testNow
	dir := t.TempDir()
	sameDir := func(o *Options) { o.StorageDir = dir }
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c := newTestClient(t, m, s, &now, sameDir)
	c.Activate(context.Background(), "K-1", "")
	now = testNow.Add(10 * 24 * time.Hour)
	m.respond("/api/client/v2/refresh", 403, map[string]string{"code": "license_expired", "message": "The license has expired."})
	if r := c.Check(context.Background()); r.Status != Expired {
		t.Fatalf("reported Expired: %+v", r)
	}
	restarted := newTestClient(t, m, s, &now, sameDir) // a new process on the same storage
	if r := restarted.EvaluateLocal(); r.Status != Expired {
		t.Errorf("Expired offline after a restart: %+v", r)
	}
	if r := restarted.Check(context.Background()); r.Status != Expired || m.count() != 2 {
		t.Errorf("within the hour no request from the new process either: %+v, %d requests", r, m.count())
	}
	now = now.Add(expiredRetry)
	if r := restarted.Check(context.Background()); r.Status != Expired || m.count() != 3 {
		t.Errorf("after the hour asked again: %+v, %d requests", r, m.count())
	}
	now = now.Add(expiredRetry)
	m.respond("/api/client/v2/refresh", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) {
		p.IssuedAt, p.RefreshAfter, p.OfflineUntil = now, now.Add(24*time.Hour), now.Add(30*24*time.Hour)
	}))})
	if r := restarted.Check(context.Background()); r.Status != Valid {
		t.Errorf("renewed: the fresh token ends it: %+v", r)
	}
	if r := newTestClient(t, m, s, &now, sameDir).EvaluateLocal(); r.Status != Valid {
		t.Errorf("valid after another restart: %+v", r)
	}
}

func TestCheckReportsANetworkFailureInLastErrorCodeAndClearsItOnSuccess(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c := newTestClient(t, m, s, &now, nil)
	c.Activate(context.Background(), "K-1", "")
	now = testNow.Add(10 * 24 * time.Hour) // due
	url := c.opts.ServerURL
	c.opts.ServerURL = "http://127.0.0.1:1" // nothing listens there
	if r := c.Check(context.Background()); r.Status != Valid || c.LastErrorCode() != "network" {
		t.Errorf("unreachable: result unchanged, LastErrorCode network: %+v, %q", r, c.LastErrorCode())
	}
	c.opts.ServerURL = url
	m.respond("/api/client/v2/refresh", 403, map[string]string{"code": "clock_offset", "message": "Clock."})
	if c.Check(context.Background()); c.LastErrorCode() != "clock_offset" {
		t.Errorf("refused: the server's code: %q", c.LastErrorCode())
	}
	m.respond("/api/client/v2/refresh", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) {
		p.IssuedAt, p.RefreshAfter, p.OfflineUntil = now, now.Add(24*time.Hour), now.Add(30*24*time.Hour)
	}))})
	if r := c.Check(context.Background()); r.Status != Valid || c.LastErrorCode() != "" {
		t.Errorf("cleared after a successful refresh: %+v, %q", r, c.LastErrorCode())
	}
}

func TestASuspensionIsNamedAndClearedWhenResumed(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c := newTestClient(t, m, s, &now, nil)
	c.Activate(context.Background(), "K-1", "")
	// A suspension comes as a signed token, not an error.
	m.respond("/api/client/v2/refresh", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.Suspended = true }))})
	c.Refresh(context.Background(), nil)
	if r := c.EvaluateLocal(); r.Status != Suspended || c.LastErrorCode() != "license_suspended" ||
		c.LastServerMessage != ErrorMessage("license_suspended", "") {
		t.Errorf("suspended and named: %+v, %q, %q", r, c.LastErrorCode(), c.LastServerMessage)
	}
	m.respond("/api/client/v2/refresh", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	c.Refresh(context.Background(), nil)
	if r := c.EvaluateLocal(); r.Status != Valid || c.LastErrorCode() != "" || c.LastServerMessage != "" {
		t.Errorf("resumed: both cleared: %+v, %q, %q", r, c.LastErrorCode(), c.LastServerMessage)
	}
}

func TestTestLicenseWarningCanBeTurnedOff(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.Test = true }))})
	c := newTestClient(t, m, s, &now, func(o *Options) { o.SuppressTestLicenseWarning = true })
	c.Activate(context.Background(), "K-1", "")
	r, w, _ := os.Pipe()
	stderr := os.Stderr
	os.Stderr = w
	c.Check(context.Background())
	os.Stderr = stderr
	w.Close()
	out, _ := io.ReadAll(r)
	if len(out) != 0 {
		t.Errorf("no warning when suppressed: %q", out)
	}
}

func TestOmitMachineName(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	m.respond("/api/client/v2/activate", 200, map[string]string{"token": s.sign(t, testPayload(nil))})
	m.respond("/api/client/v2/trial", 200, map[string]string{"token": s.sign(t, testPayload(func(p *Payload) { p.Kind, p.Trial, p.LicenseKey = "trial", true, "" }))})
	off := newTestClient(t, m, s, &now, func(o *Options) { o.MachineName, o.OmitMachineName = "", true })
	off.Activate(context.Background(), "K-1", "")
	if b, ok := m.last(t, "/api/client/v2/activate")["machineName"]; ok {
		t.Errorf("activate sent a host name: %v", b)
	}
	off.StartTrial(context.Background(), "")
	if b, ok := m.last(t, "/api/client/v2/trial")["machineName"]; ok {
		t.Errorf("trial sent a host name: %v", b)
	}
	off.Activate(context.Background(), "K-1", "Desk") // a name the app passes is still sent
	if b := m.last(t, "/api/client/v2/activate"); b["machineName"] != "Desk" {
		t.Errorf("explicit name: %v", b)
	}
	option := newTestClient(t, m, s, &now, func(o *Options) { o.OmitMachineName = true }) // MachineName "PC"
	option.StartTrial(context.Background(), "")
	if b := m.last(t, "/api/client/v2/trial"); b["machineName"] != "PC" {
		t.Errorf("MachineName option: %v", b)
	}
	on := newTestClient(t, m, s, &now, func(o *Options) { o.MachineName = "" })
	on.Activate(context.Background(), "K-1", "")
	if host, _ := os.Hostname(); m.last(t, "/api/client/v2/activate")["machineName"] != host {
		t.Errorf("default sends the host name: %v", m.last(t, "/api/client/v2/activate"))
	}
}

// installFingerprintFakes replaces the commands and files fingerprint collection uses with canned output until the test
// ends; the returned slice records every command run and file read.
func installFingerprintFakes(t *testing.T) *[]string {
	savedRun, savedRead := fingerprintRun, fingerprintRead
	t.Cleanup(func() { fingerprintRun, fingerprintRead = savedRun, savedRead })
	touched := &[]string{}
	fingerprintRun = func(name string, args ...string) string {
		*touched = append(*touched, name)
		return map[string]string{
			"reg":        "    MachineGuid    REG_SZ    abc-123",
			"cmd":        " Volume Serial Number is ABCD-1234",
			"powershell": "4C4C4544-0031-3510-8052-B4C04F333232",
			"ioreg":      "\"IOPlatformSerialNumber\" = \"C02X\"\n\"IOPlatformUUID\" = \"4C4C4544-0031-3510-8052-B4C04F333232\"",
			"diskutil":   "Volume UUID: 1234ABCD-0000-1111-2222-333344445555",
			"scutil":     "mac",
			"blkid":      "1234abcd-0000",
		}[name]
	}
	fingerprintRead = func(paths ...string) string {
		*touched = append(*touched, paths[0])
		return map[string]string{
			"/etc/machine-id":                "mid",
			"/proc/self/mountinfo":           "36 35 98:0 / / rw - ext4 /dev/sda1 rw",
			"/sys/class/dmi/id/product_uuid": "4C4C4544-0031-3510-8052-B4C04F333232",
		}[paths[0]]
	}
	return touched
}

// collectWithFakes collects a fingerprint with canned command output and files, recording what was run and read.
func collectWithFakes(t *testing.T, o FingerprintOptions) (Fingerprint, []string) {
	touched := installFingerprintFakes(t)
	return CollectFingerprintWith("ten_x", "app", o), *touched
}

// readsDiskOrBoard is the command or file in touched that only the disk or board identifier needs ("" when none).
func readsDiskOrBoard(touched []string) string {
	for _, v := range touched {
		switch v {
		case "cmd", "diskutil", "blkid", "powershell", "/proc/self/mountinfo", "/sys/class/dmi/id/product_uuid":
			return v
		}
	}
	return ""
}

func TestClientPassesExcludeOptionsToCollection(t *testing.T) {
	m, s, now := newMockServer(t), newSigner(t), testNow
	touched := installFingerprintFakes(t)
	off := newTestClient(t, m, s, &now, func(o *Options) { o.Fingerprint, o.ExcludeDiskID, o.ExcludeBoardID = nil, true, true })
	if fp := off.fingerprint(); fp.DiskID != Unavailable || fp.BoardID != Unavailable || fp.MachineID == Unavailable {
		t.Errorf("excluded through Options: %+v", fp)
	}
	if v := readsDiskOrBoard(*touched); v != "" {
		t.Errorf("client read an excluded identifier: %s", v)
	}
	*touched = nil
	on := newTestClient(t, m, s, &now, func(o *Options) { o.Fingerprint = nil })
	if fp := on.fingerprint(); fp.DiskID == Unavailable || fp.BoardID == Unavailable {
		t.Errorf("default client must read disk and board: %+v", fp)
	}
	diskOnly := newTestClient(t, m, s, &now, func(o *Options) { o.Fingerprint, o.ExcludeDiskID = nil, true })
	if fp := diskOnly.fingerprint(); fp.DiskID != Unavailable || fp.BoardID == Unavailable {
		t.Errorf("ExcludeDiskID only: %+v", fp)
	}
	boardOnly := newTestClient(t, m, s, &now, func(o *Options) { o.Fingerprint, o.ExcludeBoardID = nil, true })
	if fp := boardOnly.fingerprint(); fp.BoardID != Unavailable || fp.DiskID == Unavailable {
		t.Errorf("ExcludeBoardID only: %+v", fp)
	}
}

func TestExcludeDiskAndBoardIDs(t *testing.T) {
	all, _ := collectWithFakes(t, FingerprintOptions{})
	if all.DiskID == Unavailable || all.BoardID == Unavailable {
		t.Fatalf("defaults must read disk and board: %+v", all)
	}
	none, touched := collectWithFakes(t, FingerprintOptions{ExcludeDiskID: true, ExcludeBoardID: true})
	if none.DiskID != Unavailable || none.BoardID != Unavailable || none.MachineID != all.MachineID || none.HostName != all.HostName {
		t.Errorf("excluded: %+v", none)
	}
	if v := readsDiskOrBoard(touched); v != "" {
		t.Errorf("excluded identifier was read: %s", v)
	}
	if fp, _ := collectWithFakes(t, FingerprintOptions{ExcludeDiskID: true}); fp.DiskID != Unavailable || fp.BoardID != all.BoardID {
		t.Errorf("disk only: %+v", fp)
	}
	if fp, _ := collectWithFakes(t, FingerprintOptions{ExcludeBoardID: true}); fp.BoardID != Unavailable || fp.DiskID != all.DiskID {
		t.Errorf("board only: %+v", fp)
	}
}
