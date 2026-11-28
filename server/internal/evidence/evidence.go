// Package evidence turns a verified audit log and the running configuration
// into an audit-ready Markdown evidence pack.
package evidence

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Breaktroughf1/pramaan/server/internal/audit"
	"github.com/Breaktroughf1/pramaan/server/internal/policy"
)

// Source names the regulation the controls are drawn from.
const Source = "RBI Authentication Mechanisms for Digital Payment Transactions Directions, 2025 (RBI/2025-26/79)"

// Control is one row of the mapping.
type Control struct {
	ID          string `json:"id"`
	Requirement string `json:"requirement"`
	Reference   string `json:"reference"` // paragraph, filled in by the compliance team
	How         string `json:"-"`
	Evidence    string `json:"-"`
	Status      string `json:"-"` // Met, Not met, Not exercised
}

// DefaultControls are Pramaan's engineering interpretation. References are
// placeholders until confirmed against the official text.
var DefaultControls = []Control{
	{ID: "AUTH-01", Requirement: "Every digital payment is authenticated with at least two factors from distinct categories"},
	{ID: "AUTH-02", Requirement: "At least one factor is dynamic (unique to the authentication)"},
	{ID: "AUTH-03", Requirement: "The authentication is linked to the specific transaction (amount, payee)"},
	{ID: "AUTH-04", Requirement: "Customers can be offered factors other than SMS OTP"},
	{ID: "DEV-01", Requirement: "Device binding uses keys held in secure hardware and verified by attestation"},
	{ID: "SEC-01", Requirement: "Authentication data cannot be replayed"},
	{ID: "SEC-02", Requirement: "Knowledge factors are protected against guessing"},
	{ID: "RISK-01", Requirement: "Additional risk controls for newly bound devices"},
	{ID: "LOG-01", Requirement: "Authentication decisions are logged in a tamper-evident audit trail"},
}

// LoadControls overlays references from a JSON file: {"AUTH-01": "Para 4(a)", ...}.
func LoadControls(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// Input is everything the report needs.
type Input struct {
	Organisation string
	Entries      []audit.Entry
	Chain        audit.Result
	Keyed        bool
	Policy       policy.Config
	Attestation  map[string]any // summary of attestation settings
	Factors      []string       // enabled factor types
	References   map[string]string
	Generated    time.Time
}

type stats struct {
	decisions, approved, denied        int
	approvedLowCat, approvedNoDyn      int
	approvedNoBind                     int
	reasons                            map[string]int
	combos                             map[string]int
	levels                             map[string]int
	devices, rejectedDevices, lockouts int
	replayRejects, coolingDenials      int
	smsOnlyApprovals                   int
}

func str(v any) string { s, _ := v.(string); return s }

func num(v any) float64 { f, _ := v.(float64); return f }

func strs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, str(x))
	}
	return out
}

func collect(entries []audit.Entry, minCat int) stats {
	s := stats{reasons: map[string]int{}, combos: map[string]int{}, levels: map[string]int{}}
	for _, e := range entries {
		d := e.Data
		switch e.Type {
		case "txn.decision":
			s.decisions++
			factors := strs(d["factors"])
			sort.Strings(factors)
			combo := strings.Join(factors, " + ")
			if combo == "" {
				combo = "(none)"
			}
			if d["approved"] == true {
				s.approved++
				s.combos[combo]++
				if int(num(d["categoryCount"])) < minCat {
					s.approvedLowCat++
				}
				if d["dynamic"] != true {
					s.approvedNoDyn++
				}
				if d["txnBound"] != true {
					s.approvedNoBind++
				}
				if combo == "sms_otp" {
					s.smsOnlyApprovals++
				}
			} else {
				s.denied++
				for _, r := range strs(d["reasons"]) {
					key := r
					if i := strings.IndexAny(r, ":("); i > 0 {
						key = strings.TrimSpace(r[:i])
					}
					s.reasons[key]++
					if strings.Contains(r, "reused") || strings.Contains(r, "counter") {
						s.replayRejects++
					}
					if strings.Contains(r, "cooling") {
						s.coolingDenials++
					}
				}
			}
		case "device.registered":
			s.devices++
			s.levels[str(d["securityLevel"])]++
		case "device.rejected":
			s.rejectedDevices++
		case "pin.lockout":
			s.lockouts++
		}
	}
	return s
}

// Write renders the evidence pack.
func Write(w io.Writer, in Input) error {
	s := collect(in.Entries, in.Policy.MinCategories)
	controls := make([]Control, len(DefaultControls))
	copy(controls, DefaultControls)
	exercised := func(ok bool, n int) string {
		switch {
		case n == 0:
			return "Not exercised"
		case ok:
			return "Met"
		}
		return "Not met"
	}
	for i := range controls {
		c := &controls[i]
		c.Reference = in.References[c.ID]
		if c.Reference == "" {
			c.Reference = "_to be confirmed_"
		}
		switch c.ID {
		case "AUTH-01":
			c.How = fmt.Sprintf("Policy `%s` approves only when verified factors cover ≥ %d distinct categories (possession, knowledge, inherence), presented as ≥ %d separate factor(s).", in.Policy.Name, in.Policy.MinCategories, max(in.Policy.MinFactors, 1))
			c.Evidence = fmt.Sprintf("%d approvals; %d with fewer than %d categories.", s.approved, s.approvedLowCat, in.Policy.MinCategories)
			c.Status = exercised(s.approvedLowCat == 0 && in.Policy.MinCategories >= 2, s.approved)
		case "AUTH-02":
			c.How = fmt.Sprintf("RequireDynamic=%v. Device signatures and passkeys sign a fresh server nonce; TOTP codes are single-use.", in.Policy.RequireDynamic)
			c.Evidence = fmt.Sprintf("%d approvals without a dynamic factor.", s.approvedNoDyn)
			c.Status = exercised(s.approvedNoDyn == 0 && in.Policy.RequireDynamic, s.approved)
		case "AUTH-03":
			c.How = fmt.Sprintf("RequireTxnBinding=%v. The device key signs the canonical payload containing amount, currency, payee and purpose; passkey challenges are SHA-256 of that payload.", in.Policy.RequireTxnBinding)
			c.Evidence = fmt.Sprintf("%d approvals not bound to transaction details.", s.approvedNoBind)
			c.Status = exercised(s.approvedNoBind == 0 && in.Policy.RequireTxnBinding, s.approved)
		case "AUTH-04":
			c.How = "Enabled factors: " + strings.Join(in.Factors, ", ") + "."
			c.Evidence = fmt.Sprintf("%d approvals relied on SMS OTP alone (must be 0 under AUTH-01).", s.smsOnlyApprovals)
			c.Status = map[bool]string{true: "Met", false: "Not met"}[len(in.Factors) > 1]
		case "DEV-01":
			c.How = "Android Key Attestation and Apple App Attest are verified against configured roots before a key is bound. " + attSummary(in.Attestation)
			var lv []string
			for k, v := range s.levels {
				lv = append(lv, fmt.Sprintf("%s: %d", k, v))
			}
			sort.Strings(lv)
			c.Evidence = fmt.Sprintf("%d devices bound (%s); %d registrations rejected.", s.devices, strings.Join(lv, ", "), s.rejectedDevices)
			c.Status = exercised(s.levels["unattested"] == 0, s.devices)
		case "SEC-01":
			c.How = "Challenges are single-use and expire; transactions are consumed on approval; TOTP steps and passkey counters only move forward."
			c.Evidence = fmt.Sprintf("%d attempts rejected as replays or counter regressions.", s.replayRejects)
			c.Status = "Met"
		case "SEC-02":
			c.How = "MPINs: weak-PIN rejection, PBKDF2-HMAC-SHA256 (600k iterations), lockout after repeated failures with escalating duration."
			c.Evidence = fmt.Sprintf("%d lockouts triggered.", s.lockouts)
			c.Status = "Met"
		case "RISK-01":
			c.How = fmt.Sprintf("New devices are limited to %s per transaction for %s after binding.", minor(in.Policy.NewDeviceLimit), in.Policy.NewDeviceCooling)
			c.Evidence = fmt.Sprintf("%d transactions denied during cooling periods.", s.coolingDenials)
			c.Status = map[bool]string{true: "Met", false: "Not met"}[in.Policy.NewDeviceCooling > 0]
		case "LOG-01":
			c.How = map[bool]string{true: "HMAC-SHA256 hash chain (keyed).", false: "SHA-256 hash chain (unkeyed; configure PRAMAAN_AUDIT_KEY)."}[in.Keyed]
			c.Evidence = fmt.Sprintf("Chain verified: %d entries, head `%s`.", in.Chain.Entries, shortHash(in.Chain.Head))
			c.Status = map[bool]string{true: "Met", false: "Partially met"}[in.Keyed]
		}
	}

	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	p("# Payment authentication evidence pack\n\n")
	p("| | |\n|---|---|\n")
	p("| Organisation | %s |\n| Generated | %s |\n| Period | %s → %s |\n| Regulation | %s |\n| Policy | `%s` |\n| Audit entries | %d (chain verified) |\n\n",
		esc(in.Organisation), in.Generated.UTC().Format(time.RFC3339), orDash(in.Chain.First), orDash(in.Chain.Last), Source, in.Policy.Name, in.Chain.Entries)
	p("> This pack is produced by open-source software as supporting evidence. It is not legal advice and not a certification. Paragraph references must be confirmed by your compliance team against the official Directions.\n\n")
	p("## Control mapping\n\n| ID | Requirement | Reference | Implementation | Evidence | Status |\n|---|---|---|---|---|---|\n")
	for _, c := range controls {
		p("| %s | %s | %s | %s | %s | **%s** |\n", c.ID, esc(c.Requirement), esc(c.Reference), esc(c.How), esc(c.Evidence), c.Status)
	}
	p("\n## Decisions\n\n| Metric | Count |\n|---|---|\n| Authentication attempts | %d |\n| Approved | %d |\n| Denied | %d |\n\n", s.decisions, s.approved, s.denied)
	if len(s.combos) > 0 {
		p("### Approved factor combinations\n\n| Factors | Approvals |\n|---|---|\n")
		for _, k := range sortedByCount(s.combos) {
			p("| %s | %d |\n", esc(k), s.combos[k])
		}
		p("\n")
	}
	if len(s.reasons) > 0 {
		p("### Denial reasons\n\n| Reason | Count |\n|---|---|\n")
		for _, k := range sortedByCount(s.reasons) {
			p("| %s | %d |\n", esc(k), s.reasons[k])
		}
		p("\n")
	}
	p("## Audit trail\n\nVerify independently with:\n\n```\npramaan verify-log --audit <file>\n```\n\nThe head hash `%s` at sequence %d should be compared with the value exported to your SIEM or archive.\n", in.Chain.Head, in.Chain.Entries)
	return nil
}

func attSummary(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, m[k]))
	}
	return strings.Join(parts, "; ") + "."
}

func sortedByCount(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if m[out[i]] != m[out[j]] {
			return m[out[i]] > m[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

func minor(v int64) string { return fmt.Sprintf("₹%d.%02d", v/100, v%100) }

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func esc(s string) string { return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s) }
