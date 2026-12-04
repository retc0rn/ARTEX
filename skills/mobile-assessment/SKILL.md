---
name: mobile-assessment
description: Invoke this skill for mobile application security assessments (Android APK / iOS IPA) — static analysis, dynamic/runtime testing, and the backend APIs the app talks to.
---

# Mobile application assessment playbook

Use when the task's assessment type is `mobile`: the target is an app package (APK/IPA) plus the backend it talks to. The device work (a jailbroken iPhone, an emulator farm, a Mac build host) usually lives behind an SSH execution profile — check the task's exec binding before assuming local tooling exists.

---

## Ground rules

- Register the package under test as a `mobile_app` asset (bundle id / package name); register backend hosts and routes as `service`/`endpoint` assets. A backend route the app calls is in scope only if the engagement scope says so — when in doubt, ask.
- Static findings are leads, not findings: a hardcoded-looking string or an exported component is a `report_finding` only once its exploitability is reasoned through (reachable? sensitive? actually used?).
- If a MobSF (or similar) scan was run, **import its report** via the scan-import flow instead of redoing static analysis by hand; then verify the medium+ leads rather than trusting them.

---

## Phase 1 — Triage and unpack

1. Identify platform, framework (native, React Native, Flutter, Xamarin), and packaging (split APKs, app bundles, encrypted iOS binaries).
2. Unpack into the task workspace; record hashes of the original package.
3. Manifest/plist review: permissions vs. functionality, exported activities/services/receivers/providers, deeplink schemes, networkSecurityConfig / ATS settings.

## Phase 2 — Static analysis

- Secrets: API keys, tokens, endpoints, hardcoded credentials — verify each candidate against the backend before reporting.
- Storage: what the app writes to shared_prefs / NSUserDefaults / Keychain (keychain accessibility classes), databases, logs.
- Crypto: custom crypto, weak algorithms, hardcoded keys/IVs, TLS configuration.
- Code quality issues that matter for security: WebView settings (JS + file access), tapjacking exposure, backup flags, debuggable flags in release builds.
- Flutter/React Native: extract the interesting bits (libapp.so snapshot / JS bundle) before diving into native code.

## Phase 3 — Dynamic analysis

Requires the device profile (jailbroken iPhone / rooted emulator). Steps:

1. Install and run; map the runtime behavior against the static picture.
2. Runtime instrumentation (Frida/Objection or equivalent): local auth bypass (biometric/pin checks), jailbreak/root detection sensitivity, runtime storage dumps.
3. Transport: proxy the traffic (record it through the traffic capture so evidence is searchable); test TLS posture and certificate pinning — document the bypass method used, since a client must be able to reproduce it.
4. IPC/attack surface: deeplinks, intent/URL scheme abuse, exposed providers.

## Phase 4 — Backend API

The app's API surface is often the highest-impact area:

- Enumerate every route the app calls (from traffic capture + static strings) and register them as `endpoint` assets.
- Test the usual API classes on those routes: object-level authorization (BOLA/IDOR), function-level authorization, mass assignment, rate limiting, injection.
- A mobile-only check: does the API trust client-side claims (device id, "isPremium" flags, signed-but-not-verified payloads)?

## Definition of done (per goal)

- Package registered; platform/framework/permissions triaged.
- Static classes covered (secrets, storage, crypto, component exposure) with each candidate verified or explicitly dismissed.
- Dynamic classes covered where the device profile exists; limitations recorded where it does not.
- Backend routes enumerated and the in-scope ones tested.
- Every finding states platform/version impact and reproduction steps an engineer can follow.
