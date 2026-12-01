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
	"reflect"
	"sync"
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
		{"Microsoft Corporation", "Virtual Machine"}, {"Amazon EC2", "t3.micro"}, {"Google", "Google Compute Engine"}}
	for _, v := range vms {
		if !IsVMVendor(v[0], v[1]) {
			t.Errorf("%v: want VM", v)
		}
	}
	for _, v := range [][2]string{{"Dell Inc.", "XPS 15 9530"}, {"Microsoft Corporation", "Surface Laptop 5"}, {"LENOVO", "20XW"}, {"", ""}} {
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
	if !SysctlIsVM("1\n") || SysctlIsVM("0\n") || SysctlIsVM("") {
		t.Error("sysctl")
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
		"expired":true,"graceUntil":"2026-12-05T00:00:00Z","borrowedUntil":"2026-12-03T00:00:00Z","maxUses":10,"uses":4,"overage":true}`
	var p Payload
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	if !p.IsTrial() || p.Matching != "loose" || p.MaxAppVersion != "2.0" || !p.Expired || !p.InGrace() || !p.IsBorrowed() ||
		*p.MaxUses != 10 || *p.Uses != 4 || !p.Overage {
		t.Errorf("payload: %+v", p)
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
}
