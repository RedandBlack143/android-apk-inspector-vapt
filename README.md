# Android APK Security Inspector — Mobile VAPT Case Study

> **Responsible Disclosure Notice:** This assessment was conducted on a Closed Alpha Android build under authorized evaluation. In accordance with responsible disclosure practices, the vendor name, application name, package identifier, and cryptographic hashes have been redacted.

## Engagement Overview

| Attribute | Details |
| :--- | :--- |
| **Target Type** | Offline-First Android APK Security Inspector (Closed Alpha, v1.0.0) |
| **Test Environment** | Android Emulator — Medium Phone (API 37.0, x86_64) |
| **Static Analysis** | MobSF (Manifest, exported components, decompiled Java/Kotlin logic) |
| **Dynamic Testing** | Android Debug Bridge (ADB), Intent Injection, PID-scoped `logcat` audit |
| **Standards Referenced** | OWASP MASVS / MASTG, CWE Top 25 |
| **Overall Risk Posture** | **Low–Medium** (Strong offline/input-validation baseline; intent & error-handling hardening required pre-Beta) |

*Note on Network/API Scope:* Static analysis and runtime log inspection confirmed APK parsing runs fully offline on-device with no custom backend API endpoints; remote API interception (e.g., Burp Suite) was therefore marked Not Applicable (N/A).

---

## Security Findings Summary

| ID | Finding | CWE | Severity | Status |
| :--- | :--- | :--- | :--- | :--- |
| **MOB-01** | Referrer / Origin Spoofing via Exported `ACTION_VIEW` Intent | CWE-290 | Medium | Reproducible (100%) |
| **MOB-02** | Legacy `file://` URI Failure & Raw Exception / Path Disclosure | CWE-209 | Medium | Reproducible (100%) |
| **MOB-03** | Staged Cache Accumulation & Concurrent Intent Handling | CWE-400 | Low–Medium | Static Verified |
| **MOB-04** | Multi-Signer Certificate Hashing & Manifest Risk-Scoring Gaps | CWE-693 | Low | Static Verified |

---

## Detailed Technical Findings & Proof of Concept

### MOB-01: Referrer / Origin Spoofing & Contradictory Trust UI (Medium)

* **Attack Vector:** An exported `ACTION_VIEW` entry activity trusts the caller-supplied `android.intent.extra.REFERRER_NAME` intent extra to populate both the metadata card (`Referrer`) and Risk Indicators (`origin`).
* **Reproduction (ADB):**
  ```bash
  adb shell am start -a android.intent.action.VIEW \
    -n <redacted.package>/.MainActivity \
    -d "content://<provider>/base.apk" \
    --es android.intent.extra.REFERRER_NAME "android-app://com.android.vending"
  ```
* **Impact:** Any local malicious app can forge `com.android.vending` as the APK origin. The UI displays `Referrer: com.android.vending` directly beneath a banner warning that the file was downloaded outside the Play Store, creating a social-engineering contradiction.
* **Remediation:** Ignore untrusted caller-supplied referrer extras for security trust decisions; rely strictly on Android's verified installer APIs (`InstallSourceInfo`) or omit the referrer label for externally launched APKs.

![Sanitized PoC showing spoofed com.android.vending referrer and wrapped permission bullet](evidence/poc_02_referrer_spoofing.png)

---

### MOB-02: Legacy `file://` Handling Failure & Raw Exception Disclosure (Medium)

* **Attack Vector:** The `AndroidManifest.xml` advertises `file://` URI handling without requesting legacy external storage permissions. Under modern Android Scoped Storage, invoking the activity with a `file://` URI fails with `EACCES`, and the raw Java/OS exception string is rendered directly in the UI.
* **Reproduction (ADB):**
  ```bash
  adb shell am start -a android.intent.action.VIEW \
    -n <redacted.package>/.MainActivity \
    -d "file:///sdcard/Download/sample_valid.apk" \
    -t "application/vnd.android.package-archive"
  ```
* **Impact:** Exposes raw internal filesystem paths and OS error details (`/sdcard/Download/sample_valid.apk: open failed: EACCES (Permission denied)`) to end users (`CWE-209`) while breaking an advertised intent entry point.
* **Remediation:** Remove `file://` scheme filters from `AndroidManifest.xml` (restricting ingestion to `content://` via Storage Access Framework) and map all I/O exceptions to sanitized, user-friendly error messages.

![Sanitized PoC showing raw EACCES permission denied path disclosure](evidence/poc_01_file_uri_eacces.png)

---

### MOB-03: Staged Cache Accumulation on Rapid Intents (Low–Medium)

* **Root Cause:** Incoming APKs are copied into a private staging directory (`cacheDir/staged_apks/`) with a 30-minute cleanup window. Rapid consecutive `ACTION_VIEW` intents spawn concurrent staging jobs without canceling prior coroutines or purging previous staged files immediately.
* **Remediation:** Cancel active inspection jobs when a new intent arrives, enforce a single active staged file (or strict total cache quota), and delete previous temporary copies before staging a new APK.

---

### MOB-04: Signature & Manifest Risk-Scoring Coverage Gaps (Low)

* **Observation:** Static review showed that certificate SHA-256 display extracts only the first signing certificate (missing multi-signer APKs) and does not flag risky manifest settings such as `android:allowBackup="true"` or permissive `network_security_config.xml` cleartext rules.
* **Remediation:** Enumerate and display hashes for all signers returned by `SigningInfo` and expand static risk checks to inspect backup and cleartext traffic configurations.

---

## Verified Positive Security Controls

| Control Tested | Method | Result |
| :--- | :--- | :--- |
| **Malformed APK / ZIP Magic-Byte Validation** | Selected corrupted file lacking `PK\x03\x04` header | **PASS** — Blocked cleanly without path leakage |
| **Oversized File DoS Protection** | Static code verification | **PASS** — Enforces 512 MB file-size cap and safe private cache naming |
| **Storage Access Framework Deletion** | Deleted test APK in-app + verified via `adb shell ls /sdcard/Download/` | **PASS** — Original APK and staged copy permanently removed |
| **Insecure Logging Audit (`CWE-532`)** | Process-scoped `adb logcat -d --pid=<PID>` across scans, rotations, and deletion | **PASS** — Zero sensitive paths, SHA-256 hashes, or `FATAL EXCEPTION` crashes logged |

![Sanitized PoC showing clean invalid ZIP archive header rejection](evidence/poc_03_zip_header_validation.jpg)

![Sanitized PoC showing verified APK and staged copy deletion flow](evidence/poc_04_saf_delete_flow.jpg)

---

## Functional & UI/UX Polish Findings (Low)

* **Wrapped Permission Bullet:** Long permission strings wrap onto a new line underneath the bullet dot on the results card (visible in MOB-01 evidence).
* **Copywriting Consistency:** Deletion screen displays `"APP Deleted"` instead of `"APK Deleted"` when removing an uninstalled APK file.
* **Orientation Lifecycle:** Scan state persists across portrait/landscape rotations without crashing, though `logcat` confirms `MediaPlayer` tears down and re-initializes on each rotation.

---

## Author

**Prem Kumar N** — Cybersecurity & VAPT Analyst (CEH v13)  
[LinkedIn](https://linkedin.com/in/prem-kumar-n-9207a1270) | [GitHub](https://github.com/RedandBlack143) | [Live Security Hub](https://aegis-security-hub-sr39.onrender.com)
