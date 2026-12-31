// Package export sends Cloak findings to an outside security platform.
//
// Events use the OCSF 1.4.0 Detection Finding class (class_uid 2004):
// https://schema.ocsf.io/1.4.0/classes/detection_finding
//
// Nothing here ever reads prompt or response text. An event is built from an
// audit.Entry, which holds only identifiers, finding kinds, rule IDs and a
// score. Entry.Error is never exported, and every exported string is filtered
// because some of them (model, endpoint) are chosen by the client. The filter
// looks for shapes: it cannot recognize, say, a person's name typed into the
// model field.
package export

import (
	"regexp"
	"strings"

	"cloakline/internal/audit"
	"cloakline/internal/dlp/patterns"
)

const (
	ocsfVersion  = "1.4.0"
	classUID     = 2004
	categoryUID  = 2
	activityID   = 1 // Create
	removedValue = "removed"
	maxFieldLen  = 128
	maxListLen   = 32
)

// Event is the subset of an OCSF Detection Finding that Cloak can fill in.
type Event struct {
	ActivityID    int         `json:"activity_id"`
	CategoryUID   int         `json:"category_uid"`
	ClassUID      int         `json:"class_uid"`
	TypeUID       int         `json:"type_uid"`
	Time          int64       `json:"time"` // milliseconds since the Unix epoch
	SeverityID    int         `json:"severity_id"`
	StatusID      int         `json:"status_id"`
	ActionID      int         `json:"action_id"`
	DispositionID int         `json:"disposition_id"`
	RiskScore     int         `json:"risk_score,omitempty"`
	Message       string      `json:"message"`
	Metadata      Metadata    `json:"metadata"`
	FindingInfo   FindingInfo `json:"finding_info"`
	Unmapped      Unmapped    `json:"unmapped"`
}

// Metadata identifies the producer and schema version.
type Metadata struct {
	Version  string   `json:"version"`
	Profiles []string `json:"profiles"`
	Product  Product  `json:"product"`
}

// Product is the OCSF product object.
type Product struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
}

// FindingInfo identifies one finding.
type FindingInfo struct {
	UID   string   `json:"uid"`
	Title string   `json:"title"`
	Types []string `json:"types,omitempty"`
}

// Unmapped carries Cloak fields that have no direct OCSF attribute.
type Unmapped struct {
	Verdict        string   `json:"cloak_verdict"`
	DLPKinds       []string `json:"dlp_finding_kinds,omitempty"`
	InjectionScore int      `json:"injection_score"`
	InjectionRules []string `json:"injection_rules,omitempty"`
	RequestID      string   `json:"request_id,omitempty"`
	TenantID       string   `json:"tenant_id,omitempty"`
	KeyID          string   `json:"key_id,omitempty"`
	Endpoint       string   `json:"endpoint,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	Upstream       string   `json:"upstream,omitempty"`
	Model          string   `json:"model,omitempty"`
	DurationMS     int64    `json:"duration_ms"`
}

// Reportable reports whether an audit entry is a security finding. Clean
// requests and plain operational errors are not exported.
func Reportable(e audit.Entry) bool {
	switch e.Verdict {
	case audit.VerdictBlockedDLP, audit.VerdictBlockedPolicy, audit.VerdictRedacted, audit.VerdictWarned:
		return true
	}
	return e.InjectionScore > 0
}

// ToEvent maps an audit entry to an OCSF event with the given unique ID.
func ToEvent(e audit.Entry, uid string) Event {
	kinds := safeList(e.DLPFindings)
	rules := safeList(e.InjectionRules)

	// action_id: 1 Allowed, 2 Denied, 4 Modified.
	// disposition_id: 1 Allowed, 2 Blocked, 11 Corrected, 15 Detected, 27 Error.
	// severity_id: 2 Low, 3 Medium, 4 High.
	action, disposition, severity := 1, 15, 2
	title := "Prompt injection indicators in a request"
	switch e.Verdict {
	case audit.VerdictBlockedDLP:
		action, disposition, severity = 2, 2, 4
		title = "Request blocked by data loss prevention"
	case audit.VerdictBlockedPolicy:
		action, disposition, severity = 2, 2, 4
		title = "Request blocked by policy"
	case audit.VerdictRedacted:
		action, disposition, severity = 4, 11, 3
		title = "Sensitive data redacted from a request"
	case audit.VerdictWarned:
		action, disposition, severity = 1, 15, 2
		title = "Sensitive data detected in a request"
	case audit.VerdictUpstreamError, audit.VerdictAuthFailed, audit.VerdictError:
		// The request had injection indicators and then failed for another reason.
		action, disposition = 0, 27
	}

	score := e.InjectionScore
	if score < 0 {
		score = 0
	}

	return Event{
		ActivityID:    activityID,
		CategoryUID:   categoryUID,
		ClassUID:      classUID,
		TypeUID:       classUID*100 + activityID,
		Time:          e.Timestamp.UnixMilli(),
		SeverityID:    severity,
		StatusID:      1, // New
		ActionID:      action,
		DispositionID: disposition,
		RiskScore:     score,
		Message:       title,
		Metadata: Metadata{
			Version:  ocsfVersion,
			Profiles: []string{"security_control"},
			Product:  Product{Name: "cloakline", VendorName: "cloakline"},
		},
		FindingInfo: FindingInfo{UID: uid, Title: title, Types: kinds},
		Unmapped: Unmapped{
			Verdict:        safe(string(e.Verdict)),
			DLPKinds:       kinds,
			InjectionScore: score,
			InjectionRules: rules,
			RequestID:      safe(e.RequestID),
			TenantID:       safe(e.TenantID),
			KeyID:          safe(e.KeyID),
			Endpoint:       safe(e.Endpoint),
			Mode:           safe(e.Mode),
			Upstream:       safe(e.Upstream),
			Model:          safe(e.Model),
			DurationMS:     e.DurationMS,
		},
	}
}

var (
	fieldChars = regexp.MustCompile(`^[A-Za-z0-9._:/\-]*$`)
	// Request IDs made by the engine: 32 random hex characters.
	randomID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// Nine or more digits, allowing separators, could be an SSN, card or phone
	// number that the word-boundary patterns miss (for example "x123456789").
	longDigits = regexp.MustCompile(`\d(?:[._:/\-]*\d){8,}`)
	// Credential shapes without the word boundaries the shared patterns use.
	secretShape = regexp.MustCompile(`(?i:(?:sk|pk|token|secret|api_?key)[_-][a-z0-9\-]{16})|AKIA[0-9A-Z]{16}|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20}`)
	// dateSuffix lets dated model names such as "name-20250514" or
	// "name-2024-08-06" through: letters and short version numbers, then one date.
	dateSuffix = regexp.MustCompile(`^(?:[A-Za-z]+[._:/\-]|\d{1,2}[._\-]|[A-Za-z]+\d{1,2}[A-Za-z]*[._\-])+20\d{2}-?[01]\d-?[0-3]\d$`)
)

// safe returns s if it is a short identifier with nothing sensitive in it,
// and a fixed placeholder otherwise. It errs on the side of removing: a
// useful value lost is better than a sensitive one sent.
func safe(s string) string {
	if len(s) > maxFieldLen || !fieldChars.MatchString(s) || secretShape.MatchString(s) {
		return removedValue
	}
	// A random ID often holds long digit runs by chance. One made of digits
	// only is not treated as random.
	if randomID.MatchString(s) && strings.ContainsAny(s, "abcdef") {
		return s
	}
	if longDigits.MatchString(s) && !dateSuffix.MatchString(s) {
		return removedValue
	}
	// "_" counts as a word character, which would hide a match from \b.
	for _, variant := range []string{s, strings.ReplaceAll(s, "_", " ")} {
		for _, f := range patterns.Scan(variant) {
			// URL paths are low-tier and expected in the endpoint field.
			if f.Kind != "url_path" {
				return removedValue
			}
		}
	}
	return s
}

func safeList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) > maxListLen {
		in = in[:maxListLen]
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = safe(s)
	}
	return out
}
