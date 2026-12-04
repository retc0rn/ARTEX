package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// ---- Burp exports (burp-xml, burp-json) ----
//
// Deterministic ingestion of Burp issue exports. The rules are the other
// readers': only typed, validated fields (host URL, path, severity, confidence,
// numeric issue type, serial number) influence assets, summaries and notable
// items. The issue name, background, detail and remediation are target-shaped
// free text and stay inside the one Go-quoted fact detail. Request/response
// evidence pairs are decoded, parsed into head/body and handed out as
// ScanExchange records for the traffic store — they are evidence bytes, never
// instructions. A scanner result is not a finding: issues are recorded as
// unverified facts for the planner to check.

var (
	burpDigitsRe = regexp.MustCompile(`^[0-9]{1,20}$`)
	burpMethodRe = regexp.MustCompile(`^[A-Z]{2,20}$`)
)

// burpSeverity maps the Burp severity word to the shared name; any other
// value is "unknown".
func burpSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "information", "informational", "info":
		return "info"
	}
	return "unknown"
}

// burpConfidence maps the Burp confidence word; any other value is "unknown".
func burpConfidence(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "certain":
		return "certain"
	case "firm":
		return "firm"
	case "tentative":
		return "tentative"
	}
	return "unknown"
}

// burpSevRank orders the mapped severities for the per-item fact threshold
// (same threshold as the Nessus reader: medium and above get a fact).
func burpSevRank(name string) int {
	switch name {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	}
	return -1
}

// ---- raw HTTP message parsing (shared by both Burp readers) ----

// splitHTTPMessage splits a raw HTTP message at the first blank line into
// head lines and body.
func splitHTTPMessage(raw []byte) (head []string, body []byte) {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	sep := 4
	if idx < 0 {
		idx = bytes.Index(raw, []byte("\n\n"))
		sep = 2
	}
	if idx < 0 {
		return nil, nil
	}
	head = strings.Split(string(raw[:idx]), "\n")
	for i := range head {
		head[i] = strings.TrimRight(head[i], "\r")
	}
	return head, raw[idx+sep:]
}

// parseHTTPHeaders parses "Name: value" head lines after the start line.
// Header names must be token characters; a malformed line ends the header
// block rather than failing the message.
func parseHTTPHeaders(lines []string) map[string]string {
	if len(lines) == 0 {
		return nil
	}
	m := make(map[string]string, len(lines))
	for _, ln := range lines {
		i := strings.IndexByte(ln, ':')
		if i <= 0 {
			break
		}
		name, value := ln[:i], strings.TrimSpace(ln[i+1:])
		if !burpHeaderNameRe.MatchString(name) {
			break
		}
		m[strings.ToLower(name)] = value
	}
	return m
}

var burpHeaderNameRe = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]{1,128}$`)

// parseRawRequest splits a raw HTTP request into method, headers and body.
func parseRawRequest(raw []byte) (method string, headers map[string]string, body []byte, ok bool) {
	head, body := splitHTTPMessage(raw)
	if len(head) == 0 {
		return "", nil, nil, false
	}
	parts := strings.Fields(head[0])
	if len(parts) < 2 || !burpMethodRe.MatchString(parts[0]) {
		return "", nil, nil, false
	}
	return parts[0], parseHTTPHeaders(head[1:]), body, true
}

// parseRawResponse splits a raw HTTP response into status, headers and body.
// A message with no parseable status line yields status 0 (the recorder
// defaults it).
func parseRawResponse(raw []byte) (status int, headers map[string]string, body []byte) {
	head, body := splitHTTPMessage(raw)
	if len(head) == 0 {
		return 0, nil, nil
	}
	parts := strings.Fields(head[0])
	if len(parts) >= 2 && strings.HasPrefix(parts[0], "HTTP/") {
		status, _ = strconv.Atoi(parts[1])
	}
	return status, parseHTTPHeaders(head[1:]), body
}

// capHTTPMessage preserves a raw HTTP message within the per-message limit:
// the head (start line + headers) always survives; only an oversized body is
// omitted. trunc reports whether anything was cut.
func capHTTPMessage(raw []byte, trunc *bool) []byte {
	if len(raw) <= scanMaxExchangeBytes {
		return raw
	}
	*trunc = true
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if i := bytes.Index(raw, []byte("\n\n")); idx < 0 || (i >= 0 && i < idx) {
		idx = i
	}
	if idx < 0 || idx > scanMaxExchangeBytes {
		return raw[:scanMaxExchangeBytes]
	}
	return raw[:idx]
}

// addEvidence decodes, parses and preserves one request/response pair.
// Identical pairs within one file are recorded once. When the tool layer
// wired a sink the pair streams to the traffic store as it parses (no count
// cap); otherwise it accumulates in Exchanges. Oversized messages keep their
// head and count as truncated — evidence is degraded, never dropped.
func (s *scanIngest) addEvidence(rawURL string, req, resp []byte) {
	if len(req) == 0 && len(resp) == 0 {
		return
	}
	trunc := false
	req = capHTTPMessage(req, &trunc)
	resp = capHTTPMessage(resp, &trunc)
	h := sha256.New()
	h.Write([]byte(rawURL))
	h.Write([]byte{0})
	h.Write(req)
	h.Write([]byte{0})
	h.Write(resp)
	key := string(h.Sum(nil))
	if s.evidenceSeen[key] {
		return
	}
	s.evidenceSeen[key] = true

	method, reqH, reqB, ok := parseRawRequest(req)
	if !ok {
		method, reqH, reqB = "GET", nil, nil
	}
	status, respH, respB := parseRawResponse(resp)
	ex := ScanExchange{
		Method:          method,
		URL:             rawURL,
		Status:          status,
		RequestHeaders:  reqH,
		RequestBody:     string(reqB),
		ResponseHeaders: respH,
		ResponseBody:    string(respB),
	}
	if trunc {
		s.EvidenceTruncated++
	}
	if s.exchangeSink == nil {
		s.Exchanges = append(s.Exchanges, ex)
		return
	}
	if err := s.exchangeSink(ex); err != nil {
		s.EvidenceDropped++
		return
	}
	s.EvidenceWritten++
}

// maybeBase64 decodes s when base64Encoded is set; otherwise returns the raw
// bytes. Raw content is returned untrimmed: the trailing blank line is the
// head/body separator. A failed decode keeps the raw bytes (the evidence is
// best-effort, the typed fields carry the issue).
func maybeBase64(s string, base64Encoded bool) []byte {
	if !base64Encoded {
		return []byte(s)
	}
	raw := strings.TrimSpace(s)
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return []byte(raw)
	}
	return b
}

// ---- Burp XML issue export ----

type burpXMLHost struct {
	IP   string `xml:"ip,attr"`
	Name string `xml:",chardata"`
}

type burpXMLMessage struct {
	Base64 string `xml:"base64,attr"`
	Body   string `xml:",chardata"`
}

type burpXMLIssue struct {
	SerialNumber string         `xml:"serialNumber"`
	Type         string         `xml:"type"`
	Name         string         `xml:"name"`
	Host         burpXMLHost    `xml:"host"`
	Path         string         `xml:"path"`
	Location     string         `xml:"location"`
	Severity     string         `xml:"severity"`
	Confidence   string         `xml:"confidence"`
	Background   string         `xml:"issueBackground"`
	Detail       string         `xml:"issueDetail"`
	Remediation  string         `xml:"remediationBackground"`
	Request      burpXMLMessage `xml:"requestresponse>request"`
	Response     burpXMLMessage `xml:"requestresponse>response"`
}

// readBurpXML streams the file and decodes one <issue> element at a time. A
// file cut short keeps the issues read before the cut and is marked truncated;
// a file with no <issues> root, or with no complete issue that fails to parse,
// is an error.
func readBurpXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no issues element")
			}
			s.burpSummary()
			return nil
		}
		if err == nil {
			se, ok := tok.(xml.StartElement)
			root = root || (ok && se.Name.Local == "issues")
			if !ok || se.Name.Local != "issue" {
				continue
			}
			var is burpXMLIssue
			if err = dec.DecodeElement(&is, &se); err == nil {
				s.Events++
				s.addBurpIssue(burpIssue{
					Serial: is.SerialNumber, Type: is.Type, Name: is.Name,
					HostName: is.Host.Name, HostIP: is.Host.IP, Path: is.Path,
					Location: is.Location, Severity: is.Severity, Confidence: is.Confidence,
					Background: is.Background, Detail: is.Detail, Remediation: is.Remediation,
					Request:  maybeBase64(is.Request.Body, is.Request.Base64 == "true"),
					Response: maybeBase64(is.Response.Body, is.Response.Base64 == "true"),
				})
				continue
			}
		}
		if s.Events == 0 {
			return err
		}
		s.Truncated = true
		s.burpSummary()
		return nil
	}
}

// burpIssue is one Burp issue reduced to typed fields plus its raw evidence
// bytes; both Burp readers feed addBurpIssue.
type burpIssue struct {
	Serial, Type, Name     string
	HostName, HostIP, Path string
	Location               string
	Severity, Confidence   string
	Background, Detail     string
	Remediation            string
	Request, Response      []byte
}

func (s *scanIngest) addBurpIssue(b burpIssue) {
	if s.full() {
		return
	}
	base, host := scanURL(b.HostName)
	if base == "" {
		s.Skipped++
		return
	}
	// Optional host filter: out-of-filter issues are counted, never mixed in.
	if !s.hostAllowed(host) {
		s.Filtered++
		return
	}
	s.hosts[host] = true

	path := strings.TrimSpace(b.Path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	full, _ := scanURL(base + path)
	if full == "" {
		full = base
		path = "/"
	}
	s.urls[full] = true

	// One service asset per base URL.
	if !s.seen["svc:"+base] {
		s.seen["svc:"+base] = true
		item := assetInputItem{Type: "service", URL: base}
		if ip := net.ParseIP(b.HostIP); ip != nil {
			item.IP = ip.String()
		}
		s.Assets = append(s.Assets, item)
		s.trackAsset("svc:" + base)
	}

	sev := burpSeverity(b.Severity)
	conf := burpConfidence(b.Confidence)
	itype := strings.TrimSpace(b.Type)
	if !burpDigitsRe.MatchString(itype) {
		itype = "unknown"
	}
	serial := strings.TrimSpace(b.Serial)
	if !burpDigitsRe.MatchString(serial) {
		serial = ""
	}

	// Evidence: attach the request/response pair at import time.
	s.addEvidence(full, b.Request, b.Response)

	// Per-issue facts for medium and above; low/info aggregate into the
	// summary fact below.
	if burpSevRank(sev) >= burpSevRank("medium") {
		detail := map[string]any{
			"serial": serial, "type": itype, "name": b.Name, "severity": sev, "confidence": conf,
			"location": b.Location, "background": b.Background, "detail": b.Detail,
			"remediation": b.Remediation, "host_ip": b.HostIP,
		}
		s.note("results", "burp-type-"+itype+" ("+sev+") on "+host)
		s.fact(fmt.Sprintf("burp: issue type %s (severity %s, confidence %s) on %s; unverified scanner result", itype, sev, conf, full), detail)
		// Lead for the findings table: dedup on the serial number when the
		// export has one, else on type+URL.
		dedup := serial
		if dedup == "" {
			dedup = itype + "|" + full
		}
		detailJSON, _ := json.Marshal(detail)
		s.lead(ScanLead{
			Scanner: "burp", Name: b.Name, Severity: sev,
			Summary:  fmt.Sprintf("burp issue type %s (%s, confidence %s) on %s; unverified scanner result", itype, sev, conf, full),
			Detail:   strconv.Quote(string(detailJSON)),
			Dedup:    dedup,
			AssetKey: "svc:" + base,
			Payload: map[string]any{
				"dedup": dedup, "serial": serial, "type": itype, "url": full,
				"severity": sev, "confidence": conf,
			},
		})
	}
	s.sevCounts[sev]++
}

// burpSummary emits the one per-file severity-count fact. It runs on the
// complete and the truncated read alike.
func (s *scanIngest) burpSummary() {
	total := 0
	for _, n := range s.sevCounts {
		total += n
	}
	if total == 0 {
		return
	}
	s.fact(fmt.Sprintf("burp: %d issues: %d high, %d medium, %d low, %d info, %d unknown",
		total, s.sevCounts["high"], s.sevCounts["medium"], s.sevCounts["low"], s.sevCounts["info"], s.sevCounts["unknown"]),
		map[string]any{"counts": s.sevCounts})
}

// ---- Burp JSON (Burp Suite Enterprise scan report) ----
//
// The Enterprise JSON report shape has varied across versions; the decoder is
// deliberately tolerant: a top-level {"issues": [...]} or a bare array, the
// issue URL under site.url / origin / host, severity under severity /
// display_severity, the name under issue_type.name / name / issueType, and
// evidence either as request/response fields or an evidence[] list whose
// entries carry raw or base64 HTTP text.

type burpJSONEvidence struct {
	Type    string `json:"type"`
	Title   string `json:"title"`
	Content string `json:"content"`
	Base64  bool   `json:"base64"`
}

type burpJSONIssue struct {
	SerialNumber    json.RawMessage    `json:"serial_number"`
	SerialNumberAlt string             `json:"serialNumber"`
	Severity        string             `json:"severity"`
	DisplaySeverity string             `json:"display_severity"`
	Confidence      string             `json:"confidence"`
	Path            string             `json:"path"`
	Name            string             `json:"name"`
	IssueTypeName   string             `json:"issueType"`
	IssueType       *burpJSONTypeInfo  `json:"issue_type"`
	Site            *burpJSONSite      `json:"site"`
	Origin          string             `json:"origin"`
	Host            string             `json:"host"`
	Description     string             `json:"description"`
	Remediation     string             `json:"remediation"`
	Request         string             `json:"request"`
	Response        string             `json:"response"`
	RequestBase64   bool               `json:"request_base64"`
	ResponseBase64  bool               `json:"response_base64"`
	Evidence        []burpJSONEvidence `json:"evidence"`
}

type burpJSONTypeInfo struct {
	Name      string          `json:"name"`
	TypeIndex json.RawMessage `json:"type_index"`
}

type burpJSONSite struct {
	URL string `json:"url"`
}

// readBurpJSON streams the issues array one element at a time, accepting both
// a top-level object with an "issues" key and a bare array. A file cut short
// keeps the issues read before the cut and is marked truncated.
func readBurpJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return errors.New("not a JSON value")
	}
	wrapped := false
	if tok == json.Delim('{') {
		wrapped = true
		found := false
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key == "issues" {
				found = true
				break
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
		}
		if !found {
			return errors.New("no issues key")
		}
		if tok, err = dec.Token(); err != nil || tok != json.Delim('[') {
			return errors.New("issues is not an array")
		}
	} else if tok != json.Delim('[') {
		return errors.New("not an issues array")
	}
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			s.Truncated = true
			s.burpSummary()
			return nil
		}
		s.Events++
		s.addBurpJSONIssue(raw)
	}
	if _, err := dec.Token(); err != nil { // ']'
		s.Truncated = true
		s.burpSummary()
		return nil
	}
	if wrapped {
		if _, err := dec.Token(); err != nil { // '}'
			s.Truncated = true
		}
	}
	s.burpSummary()
	return nil
}

func (s *scanIngest) addBurpJSONIssue(raw json.RawMessage) {
	var j burpJSONIssue
	if json.Unmarshal(raw, &j) != nil {
		s.Skipped++
		return
	}
	serial := strings.Trim(string(j.SerialNumber), `"`)
	if serial == "" || serial == "null" {
		serial = j.SerialNumberAlt
	}
	sev := j.Severity
	if sev == "" {
		sev = j.DisplaySeverity
	}
	name := j.Name
	itype := ""
	if j.IssueType != nil {
		name = j.IssueType.Name
		itype = strings.Trim(string(j.IssueType.TypeIndex), `"`)
	}
	if name == "" {
		name = j.IssueTypeName
	}
	hostName := j.Origin
	if hostName == "" && j.Site != nil {
		hostName = j.Site.URL
	}
	if hostName == "" {
		hostName = j.Host
	}

	b := burpIssue{
		Serial: serial, Type: itype, Name: name, HostName: hostName, Path: j.Path,
		Severity: sev, Confidence: j.Confidence, Detail: j.Description, Remediation: j.Remediation,
	}

	if j.Request != "" || j.Response != "" {
		b.Request = maybeBase64(j.Request, j.RequestBase64)
		b.Response = maybeBase64(j.Response, j.ResponseBase64)
	} else {
		var req, resp []byte
		for _, ev := range j.Evidence {
			t := strings.ToLower(ev.Type + " " + ev.Title)
			content := maybeBase64(ev.Content, ev.Base64)
			switch {
			case req == nil && strings.Contains(t, "request"):
				req = content
			case resp == nil && strings.Contains(t, "response"):
				resp = content
			}
		}
		b.Request, b.Response = req, resp
	}
	s.addBurpIssue(b)
}
