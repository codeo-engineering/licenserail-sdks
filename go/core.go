// Package licenserail is the LicenseRail client SDK: offline license verification, activation, refresh and floating leases.
package licenserail

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Unavailable is sent for a fingerprint component that couldn't be read; it never matches.
const Unavailable = "none"

const (
	clockTolerance    = 10 * time.Minute
	issuedAtTolerance = 24 * time.Hour
)

// RevokingCodes are server error codes on which the local license is deleted; any other error keeps it. license_expired
// isn't one: the server keeps the device activated, so the license stays, is reported Expired and is refreshed again; a
// renewal makes it valid without the key.
var RevokingCodes = map[string]bool{
	"license_not_found": true, "activation_revoked": true,
	"wrong_machine": true, "invalid_token": true, "license_revoked": true,
}

// Status is the result of an offline evaluation.
type Status string

const (
	Valid            Status = "Valid"
	Missing          Status = "Missing"
	InvalidSignature Status = "InvalidSignature"
	WrongProduct     Status = "WrongProduct"
	WrongMachine     Status = "WrongMachine"
	Expired          Status = "Expired"
	OfflineTooLong   Status = "OfflineTooLong"
	ClockTampered    Status = "ClockTampered"
	Unverified       Status = "Unverified"
	Suspended        Status = "Suspended"
	// AppVersionNotAllowed: the app's version is newer than the token's maxAppVersion.
	AppVersionNotAllowed Status = "AppVersionNotAllowed"
)

// HostPlatforms are platforms whose apps run inside a host (an installation, not a computer); they match exactly.
var HostPlatforms = map[string]bool{"youtrack": true}

// Fingerprint holds the hashed device components.
type Fingerprint struct {
	MachineID string `json:"machineId"`
	DiskID    string `json:"diskId"`
	HostName  string `json:"hostName"`
	BoardID   string `json:"boardId"`
	OS        string `json:"os,omitempty"`
}

// Payload is the signed license content.
type Payload struct {
	LicenseID    string `json:"licenseId"`
	ActivationID string `json:"activationId"`
	LicenseKey   string `json:"licenseKey"`
	Product      string `json:"product"`
	Customer     string `json:"customer"`
	Kind         string `json:"kind"`
	// ExpiresAt is what the offline check enforces: the end of grace when the license has grace days; nil when the
	// license's strategy (maintain, allow) keeps it working after expiry.
	ExpiresAt *time.Time `json:"expiresAt"`
	// LicenseExpiresAt is the license's own expiry (nil = perpetual), for showing to the user; never enforced.
	LicenseExpiresAt *time.Time             `json:"licenseExpiresAt,omitempty"`
	IssuedAt         time.Time              `json:"issuedAt"`
	RefreshAfter     time.Time              `json:"refreshAfter"`
	OfflineUntil     time.Time              `json:"offlineUntil"`
	Fingerprint      Fingerprint            `json:"fingerprint"`
	Suspended        bool                   `json:"suspended"`
	EnvironmentID    string                 `json:"environmentId,omitempty"`
	Test             bool                   `json:"test,omitempty"`
	Entitlements     []string               `json:"entitlements,omitempty"`
	Metadata         map[string]interface{} `json:"metadata,omitempty"`
	Floating         bool                   `json:"floating,omitempty"`
	LeaseExpiresAt   *time.Time             `json:"leaseExpiresAt,omitempty"`
	// Trial is true for a keyless trial (never refreshed).
	Trial bool `json:"trial,omitempty"`
	// Matching is the device matching applied offline: "strict", "loose" or empty (default).
	Matching string `json:"matching,omitempty"`
	// MaxAppVersion is the newest app version the license may run; empty = any.
	MaxAppVersion string `json:"maxAppVersion,omitempty"`
	// Expired: the license expired but its strategy keeps it working (ExpiresAt is then nil).
	Expired bool `json:"expired,omitempty"`
	// GraceUntil: the license expired and works until this time (ExpiresAt is the same moment).
	GraceUntil *time.Time `json:"graceUntil,omitempty"`
	// BorrowedUntil: floating, the seat is borrowed for offline use until this time.
	BorrowedUntil *time.Time `json:"borrowedUntil,omitempty"`
	MaxUses       *int       `json:"maxUses,omitempty"`
	Uses          *int       `json:"uses,omitempty"`
	// Overage: more devices are active than the license's seats (overdraft).
	Overage bool `json:"overage,omitempty"`
}

// IsTrial reports a keyless trial (the token's trial: true): never refreshed, removed only locally. A keyed license of kind
// "trial" is an ordinary license.
func (p *Payload) IsTrial() bool { return p.Trial }

// InGrace reports that the license expired and works until GraceUntil.
func (p *Payload) InGrace() bool { return p.GraceUntil != nil }

// IsBorrowed reports a borrowed floating seat.
func (p *Payload) IsBorrowed() bool { return p.BorrowedUntil != nil }

// HasFeature reports whether the license enables the feature code.
func (p *Payload) HasFeature(code string) bool {
	for _, e := range p.Entitlements {
		if e == code {
			return true
		}
	}
	return false
}

// ParsePublicKey reads a SubjectPublicKeyInfo PEM (P-256).
func ParsePublicKey(pemText string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("licenserail: invalid PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("licenserail: not an EC public key")
	}
	return ec, nil
}

var b64urlChars = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

// VerifyToken checks the ECDSA P-256/SHA-256 signature (IEEE P1363 r||s) over the ASCII encoded body and returns the
// payload, or nil when the token is invalid.
func VerifyToken(token string, key *ecdsa.PublicKey) *Payload {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 || !b64urlChars.MatchString(parts[0]) || !b64urlChars.MatchString(parts[1]) {
		return nil
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != 64 {
		return nil
	}
	digest := sha256.Sum256([]byte(parts[0]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return nil
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	var p Payload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil
	}
	return &p
}

// HashComponent is hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw)))); blank raw gives "none".
// vendor is the organization ID (ten_..., never changes).
func HashComponent(vendor, product, part, raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return Unavailable
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%s", vendor, product, part, strings.ToUpper(t))))
	return hex.EncodeToString(sum[:])
}

func available(v string) bool { return v != "" && v != Unavailable }
func same(a, b string) bool   { return available(a) && a == b }

func (f Fingerprint) isHost() bool { return f.OS != "" && HostPlatforms[strings.ToLower(f.OS)] }

// Matches reports whether presented is the device registered was issued for (call on the registered fingerprint).
func (registered Fingerprint) Matches(presented Fingerprint) bool {
	return registered.MatchesWith(presented, "")
}

// MatchesWith applies a matching strategy (the token's "matching"): "" or "default" (board id + one other, or 2 of 3 without
// a board id), "strict" (every part the registered fingerprint has) or "loose" (any one part). Host installations match exactly.
func (registered Fingerprint) MatchesWith(presented Fingerprint, strategy string) bool {
	host := registered.isHost() || presented.isHost()
	if (strategy == "strict" || strategy == "loose") && !host {
		if registered.OS != "" && presented.OS != "" && !strings.EqualFold(registered.OS, presented.OS) {
			return false
		}
		pairs := [][2]string{{registered.MachineID, presented.MachineID}, {registered.DiskID, presented.DiskID},
			{registered.HostName, presented.HostName}, {registered.BoardID, presented.BoardID}}
		count, equal := 0, 0
		for _, p := range pairs {
			if available(p[0]) {
				count++
				if same(p[0], p[1]) {
					equal++
				}
			}
		}
		if strategy == "strict" {
			return count > 0 && equal == count
		}
		return equal > 0
	}
	if host {
		return strings.EqualFold(registered.OS, presented.OS) && same(registered.MachineID, presented.MachineID)
	}
	if registered.OS != "" && presented.OS != "" && !strings.EqualFold(registered.OS, presented.OS) {
		return false
	}
	n := 0
	if same(registered.MachineID, presented.MachineID) {
		n++
	}
	if same(registered.DiskID, presented.DiskID) {
		n++
	}
	if same(registered.HostName, presented.HostName) {
		n++
	}
	if available(registered.BoardID) {
		return same(registered.BoardID, presented.BoardID) && n >= 1
	}
	return n >= 2
}

func versionParts(v string) []int {
	v = strings.TrimLeft(strings.TrimSpace(v), "vV")
	end := 0
	for end < len(v) && (v[end] == '.' || (v[end] >= '0' && v[end] <= '9')) {
		end++
	}
	var parts []int
	for _, s := range strings.Split(v[:end], ".") {
		if s == "" {
			continue
		}
		n, err := strconv.ParseInt(s, 10, 32)
		if err != nil {
			n = 0
		}
		parts = append(parts, int(n))
	}
	return parts
}

// IsVersion reports a version the server accepts (test-vectors/versions.json): after trimming Unicode whitespace (incl.
// U+00A0 no-break space, tabs, newlines), 1-50 UTF-16 code units starting with an ASCII digit ("1.10.2", "2.0-beta").
func IsVersion(v string) bool {
	t := strings.TrimSpace(v) // unicode.IsSpace: the same set as the server's char.IsWhiteSpace
	return len(t) > 0 && utf16Length(t) <= 50 && t[0] >= '0' && t[0] <= '9'
}

// utf16Length counts UTF-16 code units, as the server (.NET string.Length) does.
func utf16Length(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2 // a surrogate pair
		} else {
			n++
		}
	}
	return n
}

// CompareVersions returns -1, 0 or 1: "1.10.2" > "1.9"; missing parts are 0; anything after the numbers (-beta) is ignored.
func CompareVersions(a, b string) int {
	x, y := versionParts(a), versionParts(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		p, q := 0, 0
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Evaluate is the offline check (identical in every SDK). lastSeen nil means the run history is missing.
func Evaluate(p *Payload, product string, machine Fingerprint, now time.Time, lastSeen *time.Time) Status {
	return EvaluateApp(p, product, machine, now, lastSeen, "")
}

// EvaluateApp is Evaluate that also compares appVersion with the token's maxAppVersion (empty appVersion: not checked).
// The token's matching picks the device rule; expired: true (no expiresAt) and graceUntil stay Valid.
func EvaluateApp(p *Payload, product string, machine Fingerprint, now time.Time, lastSeen *time.Time, appVersion string) Status {
	switch {
	case p == nil:
		return InvalidSignature
	case !strings.EqualFold(p.Product, product):
		return WrongProduct
	case !p.Fingerprint.MatchesWith(machine, p.Matching):
		return WrongMachine
	case p.Suspended:
		return Suspended
	case IsVersion(appVersion) && IsVersion(p.MaxAppVersion) && CompareVersions(appVersion, p.MaxAppVersion) > 0:
		return AppVersionNotAllowed
	case lastSeen == nil:
		return Unverified
	case now.Add(issuedAtTolerance).Before(p.IssuedAt) || now.Add(clockTolerance).Before(*lastSeen):
		return ClockTampered
	case p.ExpiresAt != nil && !now.Before(*p.ExpiresAt):
		return Expired
	case !now.Before(p.OfflineUntil):
		return OfflineTooLong
	}
	return Valid
}

func historyMac(ms, vendor, product string, m Fingerprint) string {
	key := sha256.Sum256([]byte(fmt.Sprintf("%s:run-history:%s:%s:%s", vendor, product, m.MachineID, m.BoardID)))
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte(ms))
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))[:32]
}

func encodeHistory(at time.Time, vendor, product string, m Fingerprint) string {
	ms := strconv.FormatInt(at.UnixMilli(), 10)
	return ms + "." + historyMac(ms, vendor, product, m)
}

func decodeHistory(v, vendor, product string, m Fingerprint) *time.Time {
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) != 2 {
		return nil
	}
	ms, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || ms <= 0 || !hmac.Equal([]byte(parts[1]), []byte(historyMac(parts[0], vendor, product, m))) {
		return nil
	}
	t := time.UnixMilli(ms).UTC()
	return &t
}
