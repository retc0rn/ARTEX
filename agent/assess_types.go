package agent

import "github.com/Autumn-27/artex/db"

// Per-type guidance (WS5, docs/fork/DESIGN.md §6.3). These blocks are
// code-owned constants appended AFTER the rendered (possibly DB-overridden)
// system prompt — the same pattern as untrustedContentTail / artifactSpec — so
// an edited prompt template can never suppress them and they always reflect the
// shipped vocabulary. The enum itself lives in db/assess_types.go; the prose
// lives here because only the agent layer renders prompts.
//
// Two granularities:
//   - assessmentGuidance: the long block appended to the goal decomposer's
//     system prompt (what "done" means, which assets to register, what must be
//     covered before the goal can be judged met).
//   - AssessmentBanner: the one-paragraph reminder appended to the planner,
//     worker, main-agent and reviewer system prompts mid-run.

// AssessmentBanner returns the short per-type reminder for task-runtime
// agents. Empty/unknown types render the generic banner; an empty string is
// returned only for a type with deliberately no banner (none today).
func AssessmentBanner(assessmentType string) string {
	guidance := assessmentBanners[assessmentType]
	if guidance == "" {
		guidance = assessmentBanners[db.AssessmentGeneric]
	}
	return "\n\n## Assessment type: " + bannerTypeName(assessmentType) + "\n" + guidance
}

// assessmentDecompositionGuidance returns the long per-type block for the goal
// decomposer. Empty/unknown types render the generic block.
func assessmentDecompositionGuidance(assessmentType string) string {
	guidance := decompositionGuidance[assessmentType]
	if guidance == "" {
		guidance = decompositionGuidance[db.AssessmentGeneric]
	}
	return "\n\n## Assessment type: " + bannerTypeName(assessmentType) + "\n" + guidance
}

func bannerTypeName(assessmentType string) string {
	if db.ValidAssessmentType(assessmentType) {
		return assessmentType
	}
	return db.AssessmentGeneric
}

// assessmentBanners are the mid-run reminders. Keep them short: every planner
// round and every worker run carries them.
var assessmentBanners = map[string]string{
	db.AssessmentWebapp:   `This is a WEB APPLICATION assessment. Judge coverage in web terms: endpoints, parameters, authentication/authorization boundaries, and the OWASP-class vulnerabilities of the in-scope apps. Hosts and networks matter only as far as they serve the apps.`,
	db.AssessmentAPI:      `This is an API assessment. Judge coverage in API terms: every in-scope route/operation, its auth requirements, object-level authorization (BOLA/IDOR), mass assignment, rate limits, and schema/spec drift. Register endpoints as you discover them; an unexamined route is a gap.`,
	db.AssessmentExternal: `This is an EXTERNAL perimeter assessment from the internet. Judge coverage in exposure terms: every in-scope IP/host/service surface, its fingerprinted software, and its known-vuln/misconfiguration posture. Do not assume internal-only data (no AD, no intranet); what you can reach is the whole world. Password attacks stay online-only and must respect lockout risk.`,
	db.AssessmentInternal: `This is an INTERNAL network assessment. Judge coverage in intranet terms: host/service enumeration of the in-scope segments, Active Directory objects (users/groups/computers — query_bloodhound when BloodHound data was imported), credential hygiene, lateral-movement paths, and privilege escalation. ad_object assets are first-class: register and reason about them. The internal-pentest skill carries the full playbook — load it.`,
	db.AssessmentMobile:   `This is a MOBILE application assessment. Judge coverage in mobile terms: static analysis of the package (permissions, secrets, insecure storage, component exposure), dynamic behavior (runtime tampering, local auth bypass), and transport security of its backend endpoints. Register the package as a mobile_app asset; backend endpoints still count as endpoint assets. The mobile-assessment skill carries the full playbook — load it.`,
	db.AssessmentWireless: `This is a WIRELESS assessment. Judge coverage in wireless terms: in-scope SSIDs/BSSIDs (register them as ssid assets), encryption and authentication posture (WPA2/WPA3, Enterprise vs PSK), handshake capture and offline cracking feasibility, rogue/evil-twin exposure, and client isolation. Note when a step needs physical RF proximity — that is an operator action, not something you can do remotely. The wireless-assessment skill carries the full playbook — load it.`,
	db.AssessmentGeneric:  `This is a GENERAL security assessment with no fixed playbook. Derive the coverage model from the goal and the in-scope assets; register every concrete target as an asset of the closest matching type.`,
}

// decompositionGuidance is the long block for the goal decomposer: it shapes
// the goal set itself, so it says what a complete engagement of this type must
// contain.
var decompositionGuidance = map[string]string{
	db.AssessmentWebapp:   `The goal set is complete for a web application assessment when it covers: reconnaissance of every in-scope host/app; enumeration of endpoints and parameters; authentication and session management; authorization (including object-level) checks on state-changing routes; injection classes (SQLi, XSS, SSTI, command injection) where inputs exist; file handling (upload/download/path traversal) where present; and configuration/exposure issues surfaced by scanner leads. Register in-scope targets as root_domain/subdomain/app/endpoint assets.`,
	db.AssessmentAPI:      `The goal set is complete for an API assessment when it covers: route/operation enumeration (spec files, docs, fuzzing); authentication mechanisms (tokens, keys, OAuth flows); object-level authorization on every resource route (BOLA/IDOR); function-level authorization; mass assignment and excessive data exposure; rate limiting and resource consumption; and injection into parameters and bodies. Register in-scope targets as app/endpoint assets.`,
	db.AssessmentExternal: `The goal set is complete for an external assessment when it covers: attack-surface enumeration of the in-scope IP ranges and domains (whois/DNS/ASN, subdomain discovery, port and service scanning of the perimeter); fingerprinting of every exposed service; known-vulnerability and misconfiguration verification (scanner leads first, then manual confirmation); exposed administrative interfaces; credential attack surface (web logins, VPN, mail) respecting lockout risk; and TLS/certificate posture. Register targets as root_domain/subdomain/ip/service assets.`,
	db.AssessmentInternal: `The goal set is complete for an internal assessment when it covers: host and service enumeration of the in-scope segments; SMB/LLMNR/NBT-NS and naming-service attack surface; credential harvesting opportunities (shares, tickets, cached secrets); Active Directory analysis — when BloodHound data is imported, query it (query_bloodhound) for privilege paths instead of guessing; lateral-movement paths toward high-value targets; privilege escalation on compromised hosts; and domain dominance paths (e.g. DA-equivalent access) where in scope. Register hosts as ip/service assets and directory objects as ad_object assets.`,
	db.AssessmentMobile:   `The goal set is complete for a mobile assessment when it covers: static analysis of the package (manifest, permissions, exported components, hardcoded secrets, insecure storage and logging); dynamic analysis (runtime instrumentation, local authentication and tampering resistance); transport security of every backend endpoint the app talks to (TLS posture, certificate pinning); and the relevant backend API classes (authorization, injection) for those endpoints. Register the package as a mobile_app asset and backend routes as endpoint assets.`,
	db.AssessmentWireless: `The goal set is complete for a wireless assessment when it covers: discovery and registration of in-scope SSIDs/BSSIDs (ssid assets) and their encryption/authentication posture; assessment of PSK strength (handshake capture → offline cracking feasibility; flag steps that need a GPU rig or RF proximity as operator actions); Enterprise authentication weaknesses (RADIUS/EAP configuration, credential relay) where present; rogue AP / evil-twin exposure; and client isolation and segmentation between wireless and wired segments.`,
	db.AssessmentGeneric:  `Derive the goal set from the engagement description and the in-scope assets. Prefer concrete, verifiable end states ("X is exploitable / not exploitable", "access to Y is demonstrated") over activity goals ("scanned Z"). Register every concrete target with the closest asset type.`,
}
