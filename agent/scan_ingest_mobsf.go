package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// ---- MobSF JSON report (mobsf-json) ----
//
// Deterministic ingestion of a MobSF report_json export. Typed fields (package
// name, version, rule ids, severity levels, permission names) drive the app
// asset, summaries and notables; titles, descriptions and per-file paths are
// free text and stay inside the one Go-quoted fact detail. A MobSF finding is
// an unverified scanner result, never a finding.
//
// The report layout has shifted across MobSF versions, so the decoder is
// tolerant: manifest_analysis as a list or {"manifest_findings": [...]},
// code_analysis findings as a dict keyed by rule id or a list, severity under
// severity|level.

var (
	mobsfPackageRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	mobsfRuleRe    = regexp.MustCompile(`^[A-Za-z0-9_.\-:]{1,128}$`)
	mobsfPermRe    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.]{1,128}$`)
)

// mobsfSeverity maps the MobSF level word to the shared name; any other value
// is "unknown". Positive signals (secure/good) map to info and never get a
// per-item fact.
func mobsfSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "error":
		return "high"
	case "warning":
		return "medium"
	case "info", "notice":
		return "info"
	case "secure", "good":
		return "info"
	}
	return "unknown"
}

type mobsfFinding struct {
	Rule      string
	Title     string
	Severity  string
	Desc      string
	Component string
	Files     int
}

// mobsfMeta carries the typed app metadata from the report header.
type mobsfMeta struct {
	Package, AppName, Version, FileName, AppType, SHA256 string
}

func mobsfPackage(s string) string {
	s = strings.TrimSpace(s)
	if mobsfPackageRe.MatchString(s) {
		return s
	}
	return ""
}

func mobsfRule(s string) string {
	s = strings.TrimSpace(s)
	if mobsfRuleRe.MatchString(s) {
		return s
	}
	return ""
}

// readMobSFJSON streams the report's top-level object: metadata keys are
// decoded as scalars, the analysis sections are streamed entry by entry, and
// everything else is skipped.
func readMobSFJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	var meta mobsfMeta
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			s.Truncated = true
			break
		}
		ks, _ := key.(string)
		switch ks {
		case "package_name":
			meta.Package = mobsfPackage(mobsfString(dec))
		case "app_name":
			meta.AppName = mobsfString(dec)
		case "version_name":
			meta.Version = mobsfString(dec)
		case "file_name":
			meta.FileName = mobsfString(dec)
		case "app_type":
			meta.AppType = mobsfString(dec)
		case "sha256":
			meta.SHA256 = mobsfString(dec)
		case "permissions":
			s.mobSFPermissions(dec)
		case "manifest_analysis":
			s.mobSFManifest(dec)
		case "code_analysis":
			s.mobSFCode(dec)
		case "network_security":
			s.mobSFNetwork(dec)
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				s.Truncated = true
			}
		}
	}
	// The package name may decode after the findings sections; stamp it into
	// this file's mobsf leads so two apps in one task never collide.
	if meta.Package != "" {
		for i := range s.Leads {
			if s.Leads[i].Scanner == "mobsf" {
				s.Leads[i].Dedup = meta.Package + "|" + s.Leads[i].Dedup
				s.Leads[i].Payload["dedup"] = s.Leads[i].Dedup
				s.Leads[i].AssetKey = "app:" + meta.Package
			}
		}
	}
	s.mobSFSummary(meta)
	return nil
}

// mobsfString decodes one scalar value tolerantly (numbers render as text).
func mobsfString(dec *json.Decoder) string {
	var v any
	if err := dec.Decode(&v); err != nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%v", t)
	}
	return ""
}

func (s *scanIngest) mobSFFinding(f mobsfFinding) {
	s.Events++
	rule := mobsfRule(f.Rule)
	sev := mobsfSeverity(f.Severity)
	s.sevCounts[sev]++
	if rule == "" {
		s.Skipped++
		return
	}
	// Per-item facts for medium and above; info/positive signals aggregate
	// into the summary.
	if sev == "high" || sev == "medium" {
		detail := map[string]any{
			"rule": rule, "severity": sev, "title": f.Title, "description": f.Desc,
			"component": f.Component, "files": f.Files,
		}
		s.note("results", "mobsf-"+rule+" ("+sev+")")
		s.fact(fmt.Sprintf("mobsf: rule %s (severity %s); unverified scanner result", rule, sev), detail)
		// Lead for the findings table; the package is stamped into Dedup and
		// AssetKey by the post-pass in readMobSFJSON (it may decode later).
		detailJSON, _ := json.Marshal(detail)
		s.lead(ScanLead{
			Scanner: "mobsf", Name: f.Title, Severity: sev, VulnClass: "mobile",
			Summary: fmt.Sprintf("mobsf rule %s (%s); unverified scanner result", rule, sev),
			Detail:  strconv.Quote(string(detailJSON)),
			Dedup:   rule,
			Payload: map[string]any{"dedup": rule, "rule": rule, "severity": sev, "files": f.Files},
		})
	}
}

// mobSFPermissions streams the permissions dict: dangerous permission names
// (validated tokens) are counted and noted; descriptions stay out.
func (s *scanIngest) mobSFPermissions(dec *json.Decoder) {
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		var skip json.RawMessage
		_ = dec.Decode(&skip)
		return
	}
	dangerous := 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			s.Truncated = true
			break
		}
		perm, _ := key.(string)
		var entry struct {
			Status string `json:"status"`
		}
		if err := dec.Decode(&entry); err != nil {
			var skip json.RawMessage
			_ = dec.Decode(&skip)
			continue
		}
		if strings.EqualFold(entry.Status, "dangerous") && mobsfPermRe.MatchString(perm) {
			dangerous++
			if len(s.Notable["dangerous_permissions"]) < scanNotableMax {
				s.note("dangerous_permissions", perm)
			}
		}
		s.sevCounts["_perms"]++
	}
	s.sevCounts["_perms_dangerous"] += dangerous
	_, _ = dec.Token() // '}'
}

// mobSFManifest accepts both the list form and {"manifest_findings": [...]}.
func (s *scanIngest) mobSFManifest(dec *json.Decoder) {
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		s.Truncated = true
		return
	}
	var list []struct {
		Rule      string `json:"rule"`
		Title     string `json:"title"`
		Severity  string `json:"severity"`
		Level     string `json:"level"`
		Desc      string `json:"description"`
		Component string `json:"name"`
	}
	if json.Unmarshal(raw, &list) != nil {
		var wrapped struct {
			Findings []struct {
				Rule      string `json:"rule"`
				Title     string `json:"title"`
				Severity  string `json:"severity"`
				Level     string `json:"level"`
				Desc      string `json:"description"`
				Component string `json:"name"`
			} `json:"manifest_findings"`
		}
		if json.Unmarshal(raw, &wrapped) != nil {
			s.Skipped++
			return
		}
		for _, f := range wrapped.Findings {
			s.mobSFFinding(mobsfFinding{Rule: f.Rule, Title: f.Title, Severity: firstNonEmptyStr(f.Severity, f.Level), Desc: f.Desc, Component: f.Component})
		}
		return
	}
	for _, f := range list {
		s.mobSFFinding(mobsfFinding{Rule: f.Rule, Title: f.Title, Severity: firstNonEmptyStr(f.Severity, f.Level), Desc: f.Desc, Component: f.Component})
	}
}

// mobSFCode streams code_analysis; findings may be a dict keyed by rule id or
// a list. Per-finding file paths are counted, never listed (free text).
func (s *scanIngest) mobSFCode(dec *json.Decoder) {
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		var skip json.RawMessage
		_ = dec.Decode(&skip)
		return
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			s.Truncated = true
			break
		}
		if ks, _ := key.(string); ks != "findings" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				s.Truncated = true
			}
			continue
		}
		s.mobSFFindingsValue(dec)
	}
	_, _ = dec.Token() // '}'
}

// mobSFFindingsValue decodes the findings value in dict or list form.
func (s *scanIngest) mobSFFindingsValue(dec *json.Decoder) {
	tok, err := dec.Token()
	if err != nil {
		s.Truncated = true
		return
	}
	type entry struct {
		Rule  string          `json:"rule"`
		Title string          `json:"title"`
		Level string          `json:"level"`
		Desc  string          `json:"description"`
		Meta  json.RawMessage `json:"metadata"`
		Files json.RawMessage `json:"files"`
	}
	handle := func(ruleID string, e entry) {
		rule := firstNonEmptyStr(e.Rule, ruleID)
		// metadata.level wins over level when present (newer MobSF).
		if len(e.Meta) > 0 {
			var m struct {
				Level string `json:"level"`
				Desc  string `json:"description"`
			}
			if json.Unmarshal(e.Meta, &m) == nil {
				if m.Level != "" {
					e.Level = m.Level
				}
				if e.Desc == "" {
					e.Desc = m.Desc
				}
			}
		}
		files := 0
		if len(e.Files) > 0 {
			var fm map[string]any
			var fl []any
			if json.Unmarshal(e.Files, &fm) == nil {
				files = len(fm)
			} else if json.Unmarshal(e.Files, &fl) == nil {
				files = len(fl)
			}
		}
		s.mobSFFinding(mobsfFinding{Rule: rule, Title: e.Title, Severity: e.Level, Desc: e.Desc, Files: files})
	}
	switch tok {
	case json.Delim('{'):
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				s.Truncated = true
				return
			}
			ruleID, _ := key.(string)
			var e entry
			if err := dec.Decode(&e); err != nil {
				var skip json.RawMessage
				_ = dec.Decode(&skip)
				s.Skipped++
				continue
			}
			handle(ruleID, e)
		}
		_, _ = dec.Token() // '}'
	case json.Delim('['):
		for dec.More() {
			var e entry
			if err := dec.Decode(&e); err != nil {
				s.Truncated = true
				return
			}
			handle("", e)
		}
		_, _ = dec.Token() // ']'
	default:
		var skip json.RawMessage
		_ = dec.Decode(&skip)
	}
}

// mobSFNetwork parses network_security.network_findings tolerantly.
func (s *scanIngest) mobSFNetwork(dec *json.Decoder) {
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		s.Truncated = true
		return
	}
	var wrapped struct {
		Findings []struct {
			Title string   `json:"title"`
			Level string   `json:"level"`
			Desc  string   `json:"description"`
			Scope []string `json:"scope"`
		} `json:"network_findings"`
	}
	if json.Unmarshal(raw, &wrapped) != nil {
		s.Skipped++
		return
	}
	for _, f := range wrapped.Findings {
		// Network findings carry a free-text title and no rule id; the token
		// prefix keeps the fact summary on validated data only.
		rule := mobsfRule(f.Title)
		if rule != "" {
			rule = "netsec_" + rule
		}
		s.mobSFFinding(mobsfFinding{Rule: rule, Title: f.Title, Severity: f.Level, Desc: f.Desc, Files: len(f.Scope)})
	}
}

// mobSFSummary writes the app asset and the per-file summary fact.
func (s *scanIngest) mobSFSummary(meta mobsfMeta) {
	pkg := meta.Package
	if pkg != "" {
		item := assetInputItem{Type: "app", BundleID: pkg}
		if n := bhName(meta.AppName); n != "" {
			item.AppName = n
		}
		s.Assets = append(s.Assets, item)
		s.trackAsset("app:" + pkg)
		s.note("apps", pkg)
	}
	total := s.sevCounts["high"] + s.sevCounts["medium"] + s.sevCounts["info"] + s.sevCounts["unknown"]
	if total == 0 && pkg == "" {
		return
	}
	where := pkg
	if where == "" {
		where = "unknown package"
	}
	s.fact(fmt.Sprintf("mobsf: app %s analysis: %d findings (%d high, %d medium, %d info, %d unknown), %d permissions (%d dangerous)",
		where, total, s.sevCounts["high"], s.sevCounts["medium"], s.sevCounts["info"], s.sevCounts["unknown"],
		s.sevCounts["_perms"], s.sevCounts["_perms_dangerous"]),
		map[string]any{
			"package": pkg, "app_type": meta.AppType, "version": meta.Version,
			"file_name": meta.FileName, "sha256": meta.SHA256, "counts": s.sevCounts,
		})
}
