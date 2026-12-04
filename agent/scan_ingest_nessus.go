package agent

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ---- Nessus .nessus (v2 XML) ----
//
// Deterministic ingestion of a Tenable Nessus export. The rules are the nmap
// reader's: only typed, validated fields (host name, host-ip tag, port,
// protocol, service name, severity number, plugin ID) influence assets,
// summaries and notable items. Everything the scan target can shape — the
// plugin name, synopsis, description, solution and plugin output — is kept
// only inside the one Go-quoted fact detail and never reaches a summary, a
// notable item or an instruction. A scanner result is not a finding: items are
// recorded as unverified facts for the planner to check.

var (
	nessusPluginIDRe = regexp.MustCompile(`^[0-9]{1,10}$`)
	nessusCVERe      = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
)

// nessusSeverity maps the numeric severity attribute (0..4) to a name; any
// other value is "unknown".
func nessusSeverity(s string) string {
	switch s {
	case "0":
		return "info"
	case "1":
		return "low"
	case "2":
		return "medium"
	case "3":
		return "high"
	case "4":
		return "critical"
	}
	return "unknown"
}

// nessusSeverityRank orders the mapped names for the per-item fact threshold.
func nessusSeverityRank(name string) int {
	switch name {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return -1
}

type nessusTag struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

type nessusReportItem struct {
	Port         string   `xml:"port,attr"`
	Protocol     string   `xml:"protocol,attr"`
	SvcName      string   `xml:"svc_name,attr"`
	Severity     string   `xml:"severity,attr"`
	PluginID     string   `xml:"pluginID,attr"`
	PluginName   string   `xml:"pluginName,attr"`
	Synopsis     string   `xml:"synopsis"`
	Description  string   `xml:"description"`
	Solution     string   `xml:"solution"`
	PluginOutput string   `xml:"plugin_output"`
	CVSS3        string   `xml:"cvss3_base_score"`
	CVSS         string   `xml:"cvss_base_score"`
	CVEs         []string `xml:"cve"`
}

type nessusReportHost struct {
	Name  string             `xml:"name,attr"`
	Tags  []nessusTag        `xml:"HostProperties>tag"`
	Items []nessusReportItem `xml:"ReportItem"`
}

// tag returns the first HostProperties tag with the given name, "" when absent.
func (h nessusReportHost) tag(name string) string {
	for _, t := range h.Tags {
		if t.Name == name {
			return strings.TrimSpace(t.Value)
		}
	}
	return ""
}

// readNessusXML streams the file and decodes one <ReportHost> element at a
// time. A file cut short keeps the hosts read before the cut and is marked
// truncated; a file with no NessusClientData_v2 root, or with no complete host
// that fails to parse, is an error.
func readNessusXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no NessusClientData_v2 element")
			}
			return nil
		}
		if err == nil {
			se, ok := tok.(xml.StartElement)
			root = root || (ok && se.Name.Local == "NessusClientData_v2")
			if !ok || se.Name.Local != "ReportHost" {
				continue
			}
			var h nessusReportHost
			if err = dec.DecodeElement(&h, &se); err == nil {
				s.Events++
				s.addNessusHost(h)
				continue
			}
		}
		if s.Events == 0 {
			return err
		}
		s.Truncated = true
		return nil
	}
}

// nessusWebScheme returns the URL scheme of a Nessus web service, "" otherwise.
// Nessus reports web services as svc_name www/https (or http variants).
func nessusWebScheme(svc string, port int) string {
	switch svc {
	case "https":
		return "https"
	case "www", "http", "http-alt":
		if port == 443 || port == 8443 {
			return "https"
		}
		return "http"
	}
	return ""
}

// nessusPortKey dedupes service assets per host port/protocol.
type nessusPortKey struct {
	Port  int
	Proto string
}

func (s *scanIngest) addNessusHost(h nessusReportHost) {
	if s.full() {
		return
	}
	host := scanHostOf(h.Name)
	if host == "" {
		host = scanHostOf(h.tag("host-ip"))
	}
	if host == "" {
		s.Skipped++
		return
	}
	s.hosts[host] = true

	// host-ip is typed scanner data; the FQDN and OS tags are kept in the fact
	// detail only (never bound, never summarized) unless the operator-scanned
	// name itself is the hostname.
	hostIP := ""
	if ip := net.ParseIP(h.tag("host-ip")); ip != nil {
		hostIP = ip.String()
	}

	counts := map[string]int{}
	type lead struct {
		pluginID string
		sev      string
		port     int
		proto    string
		svc      string
	}
	var mediumUp []lead
	seen := map[nessusPortKey]bool{}
	var open []db.PortService

	for _, it := range h.Items {
		sev := nessusSeverity(it.Severity)
		counts[sev]++

		port, perr := strconv.Atoi(it.Port)
		validPort := perr == nil && port > 0 && port <= 65535
		proto := strings.ToLower(it.Protocol)
		if proto != "tcp" && proto != "udp" && proto != "sctp" {
			proto = ""
		}
		svc := bbotToken(it.SvcName)
		if svc == "" {
			svc = "unknown"
		}

		if validPort && proto != "" {
			key := nessusPortKey{Port: port, Proto: proto}
			if !seen[key] {
				seen[key] = true
				s.Ports++
				open = append(open, db.PortService{Port: port, Service: svc})
				s.note("ports", fmt.Sprintf("%s %d/%s %s", host, port, proto, svc))
				if scheme := nessusWebScheme(svc, port); scheme != "" && proto == "tcp" {
					u := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
					s.urls[u] = true
					s.note("urls", u)
					s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u, IP: host})
					s.trackAsset("svc:" + u)
				} else {
					s.Assets = append(s.Assets, assetInputItem{Type: "service", IP: host, Port: port, ServiceName: svc})
					s.trackAsset("svc:" + host + ":" + strconv.Itoa(port) + "/" + proto)
				}
			}
		}

		// Per-item facts only for medium and above; low/info items stay
		// aggregated in the per-host summary to keep the graph lean.
		if nessusSeverityRank(sev) >= nessusSeverityRank("medium") && nessusPluginIDRe.MatchString(it.PluginID) {
			mediumUp = append(mediumUp, lead{pluginID: it.PluginID, sev: sev, port: port, proto: proto, svc: svc})
			var cves []string
			for _, c := range it.CVEs {
				if nessusCVERe.MatchString(c) {
					cves = append(cves, c)
				}
			}
			where := host
			assetKey := "host:" + host
			if validPort && proto != "" {
				where = fmt.Sprintf("%s port %d/%s", host, port, proto)
				if scheme := nessusWebScheme(svc, port); scheme != "" && proto == "tcp" {
					assetKey = "svc:" + scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
				} else {
					assetKey = "svc:" + host + ":" + strconv.Itoa(port) + "/" + proto
				}
			}
			detail := map[string]any{
				"plugin_id": it.PluginID, "name": it.PluginName, "port": it.Port,
				"protocol": it.Protocol, "svc_name": it.SvcName, "severity": sev,
				"cvss3_base_score": it.CVSS3, "cvss_base_score": it.CVSS, "cve": cves,
				"synopsis": it.Synopsis, "description": it.Description,
				"solution": it.Solution, "plugin_output": it.PluginOutput,
			}
			s.note("results", "nessus-plugin-"+it.PluginID+" ("+sev+") on "+host)
			s.fact(fmt.Sprintf("nessus: plugin %s (severity %s) on %s; unverified scanner result", it.PluginID, sev, where), detail)
			// A lead is the same claim in the findings table: unverified until an
			// agent reproduces it. The dedup key re-imports idempotently.
			detailJSON, _ := json.Marshal(detail)
			s.lead(ScanLead{
				Scanner: "nessus", Name: it.PluginName, Severity: sev,
				Summary:  fmt.Sprintf("nessus plugin %s (%s) on %s; unverified scanner result", it.PluginID, sev, where),
				Detail:   strconv.Quote(string(detailJSON)),
				Dedup:    it.PluginID + "|" + host + "|" + it.Port + "|" + proto,
				AssetKey: assetKey,
				Payload: map[string]any{
					"dedup":     it.PluginID + "|" + host + "|" + it.Port + "|" + proto,
					"plugin_id": it.PluginID, "host": host, "port": it.Port, "protocol": proto,
					"severity": sev, "cve": cves,
				},
			})
		}
	}

	// The host asset: IP hosts bind nothing extra; a hostname host binds to its
	// host-ip when the scanner resolved one.
	if net.ParseIP(host) != nil {
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host, OpenPorts: open})
		s.trackAsset("host:" + host)
	} else if hostIP != "" {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
		s.trackAsset("host:" + host)
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: hostIP, BoundDomains: []string{host}, OpenPorts: open})
	} else {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
		s.trackAsset("host:" + host)
	}

	total := 0
	for _, n := range counts {
		total += n
	}
	s.note("hosts", fmt.Sprintf("%s (%d report items, %d medium+)", host, total, len(mediumUp)))
	s.fact(fmt.Sprintf("nessus: host %s has %d report items: %d critical, %d high, %d medium, %d low, %d info, %d unknown",
		host, total, counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"], counts["unknown"]),
		map[string]any{
			"name": h.Name, "host_ip": hostIP, "host_fqdn": h.tag("host-fqdn"), "os": h.tag("operating-system"),
			"counts": counts,
		})
}
