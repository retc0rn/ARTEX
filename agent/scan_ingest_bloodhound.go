package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ---- BloodHound ingest (bloodhound-json) ----
//
// Deterministic ingestion of SharpHound / BloodHound CE JSON exports (single
// files or the collection zip, handled by the tool layer). Nodes and relations
// stream in batches to the bh_* tables through a sink — full depth, no item
// cap — and a deterministic summary (counts, high-value targets, top
// attack-path targets) lands as facts. Object names are untrusted text: they
// are charset-validated, and the summary uses names only when they validate.
// Free-text properties (description et al.) never leave the export; typed
// scalar properties are stored in props JSONB and read back through
// query_bloodhound, whose output is untrusted-framed tool output.

// BHStore is the BloodHound graph persistence used by ingest_scan_output and
// query_bloodhound. *db.DB implements it.
type BHStore interface {
	UpsertBHNodes(ctx context.Context, expID int64, batch []db.BHNode) (int, error)
	UpsertBHEdges(ctx context.Context, expID int64, batch []db.BHEdge) (int, error)
	QueryBHNodes(ctx context.Context, expID int64, f db.BHNodeFilter) ([]db.BHNode, int, error)
	QueryBHEdges(ctx context.Context, expID int64, f db.BHEdgeFilter) ([]db.BHEdge, int, error)
	BHStats(ctx context.Context, expID int64) (map[string]int, map[string]int, error)
}

// BHSink receives streamed batches during parsing.
type BHSink interface {
	WriteBHNodes(batch []db.BHNode) error
	WriteBHEdges(batch []db.BHEdge) error
}

// bhStoreSink adapts the exploration-scoped store to the parser's sink.
type bhStoreSink struct {
	ctx   context.Context
	store BHStore
	expID int64
}

func (b *bhStoreSink) WriteBHNodes(batch []db.BHNode) error {
	_, err := b.store.UpsertBHNodes(b.ctx, b.expID, batch)
	return err
}

func (b *bhStoreSink) WriteBHEdges(batch []db.BHEdge) error {
	_, err := b.store.UpsertBHEdges(b.ctx, b.expID, batch)
	return err
}

var (
	// SIDs (S-1-5-21-...), GUIDs (with or without braces) and plain names.
	bhIDRe = regexp.MustCompile(`^[A-Za-z0-9_.{}()\-]{1,128}$`)
	// SAM/UPN-style display names: no control characters, single line.
	bhNameRe   = regexp.MustCompile(`^[^\x00-\x1f]{1,256}$`)
	bhDomainRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,256}$`)
	// Edge kinds are BloodHound relation names: letters only.
	bhEdgeKindRe = regexp.MustCompile(`^[A-Za-z]{2,64}$`)
)

// bhDangerousInbound are the edge kinds counted for the "top attack-path
// targets" summary: inbound control relations.
var bhDangerousInbound = map[string]bool{
	"GenericAll": true, "GenericWrite": true, "WriteDacl": true, "WriteOwner": true,
	"Owns": true, "ForceChangePassword": true, "AllExtendedRights": true,
	"AdminTo": true, "AddMember": true, "AllowedToAct": true, "AllowedToDelegate": true,
}

func bhID(s string) string {
	s = strings.TrimSpace(s)
	if bhIDRe.MatchString(s) {
		return s
	}
	return ""
}

func bhName(s string) string {
	s = strings.TrimSpace(s)
	if bhNameRe.MatchString(s) {
		return s
	}
	return ""
}

// bhKindFromName determines the object kind from the file or zip-entry name
// (SharpHound and CE both name entries like 20240101_users.json).
func bhKindFromName(name string) string {
	base := strings.ToLower(filepath.Base(name))
	base = strings.TrimSuffix(base, ".json")
	for pl, sing := range map[string]string{
		"users": "user", "groups": "group", "computers": "computer",
		"domains": "domain", "ous": "ou", "gpos": "gpo", "containers": "container",
	} {
		if base == pl || strings.HasSuffix(base, "_"+pl) {
			return sing
		}
	}
	return ""
}

// bhRawObject captures every relation field spelling used by legacy
// SharpHound and BloodHound CE; which fields are present decides the edges.
type bhRawObject struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectId         string `json:"ObjectId"`
	ObjectID         string `json:"ObjectID"`
	Properties       struct {
		Name      string `json:"name"`
		Domain    string `json:"domain"`
		HighValue bool   `json:"highvalue"`
		Enabled   *bool  `json:"enabled"`
		// Typed scalar properties kept in props JSONB.
		AdminCount              bool    `json:"admincount"`
		DontReqPreauth          bool    `json:"dontreqpreauth"`
		UnconstrainedDelegation bool    `json:"unconstraineddelegation"`
		TrustedToAuth           bool    `json:"trustedtoauth"`
		PwdNeverExpires         bool    `json:"pwdneverexpires"`
		Sensitive               bool    `json:"sensitive"`
		HasLAPS                 bool    `json:"haslaps"`
		PwdLastSet              float64 `json:"pwdlastset"`
		LastLogon               float64 `json:"lastlogon"`
		LastLogonTimestamp      float64 `json:"lastlogontimestamp"`
		WhenCreated             float64 `json:"whencreated"`
		ServicePrincipalNames   []any   `json:"serviceprincipalnames"`
	} `json:"Properties"`
	Aces               []bhRawAce     `json:"Aces"`
	Members            []bhRawMember  `json:"Members"`
	LocalAdmins        bhRawResults   `json:"LocalAdmins"`
	RemoteDesktopUsers bhRawResults   `json:"RemoteDesktopUsers"`
	DcomUsers          bhRawResults   `json:"DcomUsers"`
	PSRemoteUsers      bhRawResults   `json:"PSRemoteUsers"`
	Sessions           bhRawSessions  `json:"Sessions"`
	AllowedToDelegate  []bhRawMember  `json:"AllowedToDelegate"`
	AllowedToAct       []bhRawMember  `json:"AllowedToAct"`
	HasSIDHistory      []bhRawMember  `json:"HasSIDHistory"`
	ChildObjects       []bhRawMember  `json:"ChildObjects"`
	Links              []bhRawGPOLink `json:"Links"`
	Trusts             []bhRawTrust   `json:"Trusts"`
}

type bhRawAce struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalId   string `json:"PrincipalId"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
}

type bhRawMember struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectId         string `json:"ObjectId"`
	ObjectType       string `json:"ObjectType"`
}

type bhRawResults struct {
	Results []bhRawMember `json:"Results"`
}

type bhRawSessions struct {
	Results []struct {
		ComputerSID string `json:"ComputerSID"`
		ComputerId  string `json:"ComputerId"`
		UserSID     string `json:"UserSID"`
		UserId      string `json:"UserId"`
	} `json:"Results"`
}

type bhRawGPOLink struct {
	GUID             string `json:"GUID"`
	ObjectIdentifier string `json:"ObjectIdentifier"`
}

type bhRawTrust struct {
	TargetDomainSid string `json:"TargetDomainSid"`
	TargetDomainID  string `json:"TargetDomainId"`
	TrustDirection  string `json:"TrustDirection"`
}

func bhMemberID(m bhRawMember) string { return bhID(firstNonEmptyStr(m.ObjectIdentifier, m.ObjectId)) }

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// bhProps selects the typed scalar properties for the props column; free text
// (description, operating system strings, …) never leaves the export.
func bhProps(o *bhRawObject) json.RawMessage {
	p := o.Properties
	m := map[string]any{}
	if p.AdminCount {
		m["admincount"] = true
	}
	if p.DontReqPreauth {
		m["dontreqpreauth"] = true
	}
	if p.UnconstrainedDelegation {
		m["unconstraineddelegation"] = true
	}
	if p.TrustedToAuth {
		m["trustedtoauth"] = true
	}
	if p.PwdNeverExpires {
		m["pwdneverexpires"] = true
	}
	if p.Sensitive {
		m["sensitive"] = true
	}
	if p.HasLAPS {
		m["haslaps"] = true
	}
	if p.PwdLastSet != 0 {
		m["pwdlastset"] = p.PwdLastSet
	}
	if p.LastLogon != 0 {
		m["lastlogon"] = p.LastLogon
	}
	if p.LastLogonTimestamp != 0 {
		m["lastlogontimestamp"] = p.LastLogonTimestamp
	}
	if p.WhenCreated != 0 {
		m["whencreated"] = p.WhenCreated
	}
	if n := len(p.ServicePrincipalNames); n > 0 {
		m["spn_count"] = n
	}
	b, _ := json.Marshal(m)
	return b
}

// bhPending buffers parsed rows and flushes them to the sink in batches.
type bhPending struct {
	nodes []db.BHNode
	edges []db.BHEdge
}

func (p *bhPending) flush(s *scanIngest) error {
	if s.bhSink == nil {
		p.nodes, p.edges = nil, nil
		return nil
	}
	if len(p.nodes) > 0 {
		if err := s.bhSink.WriteBHNodes(p.nodes); err != nil {
			return fmt.Errorf("writing bh nodes: %w", err)
		}
		p.nodes = nil
	}
	if len(p.edges) > 0 {
		if err := s.bhSink.WriteBHEdges(p.edges); err != nil {
			return fmt.Errorf("writing bh edges: %w", err)
		}
		p.edges = nil
	}
	return nil
}

// readBloodhoundJSON streams one SharpHound/CE JSON file (the data array one
// object at a time). The object kind comes from the file name. A file cut
// short keeps what was read and is marked truncated.
func readBloodhoundJSON(r io.Reader, s *scanIngest) error {
	kind := bhKindFromName(s.srcName)
	if kind == "" {
		return errors.New("cannot determine the BloodHound object type from the file name (want users/groups/computers/domains/ous/gpos/containers, e.g. 20240101_users.json)")
	}
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	pend := &bhPending{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			s.Truncated = true
			return pend.flush(s)
		}
		if key != "data" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				s.Truncated = true
				return pend.flush(s)
			}
			continue
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return errors.New("data is not an array")
		}
		for dec.More() {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				s.Truncated = true
				break
			}
			s.Events++
			s.addBHObject(raw, kind, pend)
			if len(pend.nodes) >= 500 || len(pend.edges) >= 1000 {
				if err := pend.flush(s); err != nil {
					return err
				}
			}
		}
		if _, err := dec.Token(); err != nil { // ']'
			s.Truncated = true
		}
	}
	return pend.flush(s)
}

func (s *scanIngest) addBHObject(raw json.RawMessage, kind string, pend *bhPending) {
	var o bhRawObject
	if json.Unmarshal(raw, &o) != nil {
		s.Skipped++
		return
	}
	id := bhID(firstNonEmptyStr(o.ObjectIdentifier, o.ObjectId, o.ObjectID))
	if id == "" {
		s.Skipped++
		return
	}
	node := db.BHNode{
		ObjectID:  id,
		Kind:      kind,
		Name:      bhName(o.Properties.Name),
		Domain:    "",
		HighValue: o.Properties.HighValue,
		Enabled:   o.Properties.Enabled,
		Props:     bhProps(&o),
	}
	if d := strings.ToUpper(strings.TrimSpace(o.Properties.Domain)); bhDomainRe.MatchString(d) {
		node.Domain = d
	}
	pend.nodes = append(pend.nodes, node)
	s.BHNodes++
	s.bhNodeCounts[kind]++
	if node.HighValue && node.Name != "" && len(s.bhHighValues) < 500 {
		s.bhHighValues = append(s.bhHighValues, node.Name)
	}

	add := func(src, dst, k string) {
		src, dst = bhID(src), bhID(dst)
		if src == "" || dst == "" || !bhEdgeKindRe.MatchString(k) {
			return
		}
		pend.edges = append(pend.edges, db.BHEdge{Src: src, Dst: dst, Kind: k})
		s.BHEdges++
		s.bhEdgeCounts[k]++
		if bhDangerousInbound[k] {
			s.bhInbound[dst]++
		}
	}

	// ACLs: the principal holds RightName on this object.
	for _, a := range o.Aces {
		add(firstNonEmptyStr(a.PrincipalSID, a.PrincipalId), id, a.RightName)
	}
	// Group membership: member -[MemberOf]-> this group.
	for _, m := range o.Members {
		add(bhMemberID(m), id, "MemberOf")
	}
	// Local admin / remote access results: principal -[Right]-> this computer.
	for _, m := range o.LocalAdmins.Results {
		add(bhMemberID(m), id, "AdminTo")
	}
	for _, m := range o.RemoteDesktopUsers.Results {
		add(bhMemberID(m), id, "CanRDP")
	}
	for _, m := range o.PSRemoteUsers.Results {
		add(bhMemberID(m), id, "CanPSRemote")
	}
	for _, m := range o.DcomUsers.Results {
		add(bhMemberID(m), id, "ExecuteDCOM")
	}
	// Sessions: this computer -[HasSession]-> user.
	for _, sess := range o.Sessions.Results {
		add(firstNonEmptyStr(sess.ComputerSID, sess.ComputerId), firstNonEmptyStr(sess.UserSID, sess.UserId), "HasSession")
	}
	// Delegation: this object -[AllowedToDelegate]-> target; RBCD lists the
	// principals allowed to act on this object.
	for _, m := range o.AllowedToDelegate {
		add(id, bhMemberID(m), "AllowedToDelegate")
	}
	for _, m := range o.AllowedToAct {
		add(bhMemberID(m), id, "AllowedToAct")
	}
	for _, m := range o.HasSIDHistory {
		add(id, bhMemberID(m), "HasSIDHistory")
	}
	// Containment and GPO links.
	for _, m := range o.ChildObjects {
		add(id, bhMemberID(m), "Contains")
	}
	for _, l := range o.Links {
		add(firstNonEmptyStr(l.GUID, l.ObjectIdentifier), id, "GPLink")
	}
	// Trusts: A -[TrustedBy]-> B when B trusts A.
	for _, tr := range o.Trusts {
		target := bhID(firstNonEmptyStr(tr.TargetDomainSid, tr.TargetDomainID))
		if target == "" {
			continue
		}
		switch strings.ToLower(tr.TrustDirection) {
		case "inbound":
			add(id, target, "TrustedBy")
		case "outbound":
			add(target, id, "TrustedBy")
		case "bidirectional":
			add(id, target, "TrustedBy")
			add(target, id, "TrustedBy")
		}
	}
}

// bhSummary appends the deterministic BloodHound summary facts: per-kind
// object and relation counts, high-value targets, and the top attack-path
// targets by inbound dangerous relations. It no-ops when no BloodHound data
// was parsed. Names appear only when they validated at parse time.
func (s *scanIngest) bhSummary() {
	if s.BHNodes == 0 && s.BHEdges == 0 {
		return
	}
	kindList := func(m map[string]int) string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
		}
		return strings.Join(parts, ", ")
	}
	s.fact(fmt.Sprintf("bloodhound: %d objects (%s), %d relations (%s)",
		s.BHNodes, kindList(s.bhNodeCounts), s.BHEdges, kindList(s.bhEdgeCounts)),
		map[string]any{"node_counts": s.bhNodeCounts, "edge_counts": s.bhEdgeCounts, "persisted": s.bhSink != nil})
	if len(s.bhHighValues) > 0 {
		shown := s.bhHighValues
		if len(shown) > 20 {
			shown = shown[:20]
		}
		s.note("bh_highvalue", fmt.Sprintf("%d high-value targets, first: %s", len(s.bhHighValues), strings.Join(shown, ", ")))
	}
	// Top attack-path targets by inbound dangerous relations.
	type deg struct {
		id string
		n  int
	}
	var tops []deg
	for id, n := range s.bhInbound {
		tops = append(tops, deg{id, n})
	}
	sort.Slice(tops, func(i, j int) bool {
		if tops[i].n != tops[j].n {
			return tops[i].n > tops[j].n
		}
		return tops[i].id < tops[j].id
	})
	if len(tops) > 10 {
		tops = tops[:10]
	}
	if len(tops) > 0 {
		parts := make([]string, 0, len(tops))
		for _, d := range tops {
			parts = append(parts, fmt.Sprintf("%s (%d)", d.id, d.n))
		}
		s.fact(fmt.Sprintf("bloodhound: top attack-path targets by inbound dangerous relations: %s", strings.Join(parts, ", ")),
			map[string]any{"top_targets": parts})
	}
}
