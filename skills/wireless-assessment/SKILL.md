---
name: wireless-assessment
description: Invoke this skill for wireless network assessments — SSID/BSSID enumeration, encryption posture, handshake capture and cracking feasibility, rogue AP exposure, and segmentation.
---

# Wireless assessment playbook

Use when the task's assessment type is `wireless`: the targets are WLANs and their clients. Much of this work is **RF-local** — an agent cannot move a radio; when a step needs physical proximity or a specific adapter, record it as an operator action instead of pretending it ran.

---

## Ground rules

- Register every in-scope network as an `ssid` asset (SSID + BSSID(s) + band/channel + security in the note/attributes). A discovered network that is NOT in scope gets recorded as out-of-scope context, never tested.
- Deauthentication and other active RF attacks are disruptive: only when the engagement explicitly authorizes them, against in-scope BSSIDs, and logged with timestamps.
- Capture files (pcap/handshakes) are evidence: keep them in the task workspace and reference paths in findings.
- Offline cracking belongs on the dedicated GPU rig: if an exec profile for cracking exists, route hashcat there; never crack on a survey laptop profile.

---

## Phase 1 — Survey

1. Enumerate in-scope SSIDs/BSSIDs: channels, bands, signal, security (Open/WEP/WPA2/WPA3, PSK vs Enterprise), vendor from OUI.
2. Note neighboring/lookalike networks: similar names are rogue-AP context; record, do not touch unless in scope.
3. Map the wired relationship: which SSID bridges to which VLAN/subnet (from documentation or a joined test client).

## Phase 2 — PSK networks

- Handshake capture: passive first (wait for a client join); active deauth only when authorized.
- PMKID attack where the AP supports it (clientless) — note which APs are PMKID-susceptible even when cracking is not attempted.
- Cracking feasibility: assess PSK strength from policy/wordlist runs on the cracking profile; report time-to-crack estimates with the rig used, not absolute claims.

## Phase 3 — Enterprise (802.1X) networks

- Identify EAP methods in use (PEAP-MSCHAPv2 vs EAP-TLS etc.) from beacons/probes and RADIUS config evidence.
- Certificate validation posture: will clients accept a rogue RADIUS cert? (Evidence = config baselines or an authorized evil-twin test.)
- Credential relay / rogue AP (hostapd-wpe style) only with explicit authorization; log captured attempts as evidence, treat any captured credential per the engagement's credential-handling rules.

## Phase 4 — Segmentation and clients

- From an authorized association (test credentials), verify client isolation: can wireless clients reach each other? Can they reach the wired intranet, and which segments?
- Guest networks: confirm they cannot reach corporate resources; test captive-portal bypass only if in scope.
- WPS: check for enabled WPS (PIN attacks) on in-scope APs.

## Definition of done (per goal)

- Every in-scope SSID registered with its security posture and the evidence (capture/screenshot paths).
- For each PSK network: handshake/PMKID feasibility assessed; cracking attempted or explicitly deferred (with rig and estimate).
- For each Enterprise network: EAP methods and client-validation posture documented.
- Segmentation questions answered from an authorized association.
- All disruptive actions logged with timestamps; all operator-action-only steps (RF proximity, adapter mode) called out as such.
