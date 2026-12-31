# Çeri Android

Çeri is an Android security and file-inspection application for Android 7.0+ (API 24+), built with JDK 17 and Android SDK 37. The active release candidate is maintained on the 1.4.4 / versionCode 32 line; publication remains gated on CI, security-feed and physical-device validation.

## Bilge model attribution and license

Any use or distribution of the Bilge model or a model derived from it must display the required attribution and a link to the license. Use the official wording:

**Built with Bilge — https://bilge.gov.tr/license**

The accepted Turkish equivalent is **Bilge ile geliştirilmiştir**. Do not imply TÜBİTAK/BİLGEM endorsement, certification or sponsorship.

## Privacy disclosures

Before enabling shared-folder monitoring or the local DNS filter, Çeri explains the data scope, local processing, Cloudflare DNS-over-TLS handling, limitations and how to stop the feature, then asks for the user's explicit consent. See [Google Play submission preparation](PLAY_STORE_SUBMISSION.md) for the permission and foreground-service declaration checklist.

## Current capabilities

- **Quick and Deep scans:** Quick mode prioritizes Downloads, Documents, shared app media and installable/executable formats. Deep mode performs full-content SHA-256 checks on accessible shared-storage files. Android-protected locations and other apps' private data remain inaccessible.
- **Installed package review:** visible installed packages are reviewed for sensitive permission combinations, accessibility services, debuggable/test flags and exported components. Factory-installed/system-updated packages and apps installed by Google Play or Samsung Galaxy Store are skipped, as configured. Sideloaded and unknown-installer apps remain in scope. APK copies found independently in shared storage are still scanned.
- **Post-install review:** package install/update events queue a local WorkManager review with the same factory/system-app and trusted-store exclusions. Sideloaded and unknown-installer user apps are checked. This is post-install triage; Android does not let this app block another app's installation.
- **SHA-256 reputation:** local user-provided hashes and a separately stored online feed are checked. Online feed refresh validates HTTPS, response size and hash row structure before replacing the active feed; failed refreshes preserve the previous data. A hash match identifies an exact file, not modified variants.
- **YARA-X scanning:** native YARA-X scans supported executable/installable candidates and selected archive entries. The bundled rule set contains 16 Android capability-correlation rules covering SMS, notification access, overlays, accessibility, clipboard access, device administration, boot persistence, dynamic code loading, app installation, network access, file-encryption APIs, WebView bridges and related combinations. All matches are review signals; none proves malicious behavior. Users can import additional YARA files.
- **Manual APK inspection:** reports package metadata, sensitive permissions, signing-certificate fingerprint, known-hash result and YARA-X rule matches.
- **Opt-in shared-folder monitoring:** foreground service watches accessible Download, Documents, Pictures and DCIM folders and their bounded subdirectory trees. New APK/archive candidates are hashed and inspected. A separate burst heuristic warns when many distinct files are written, moved or deleted in a short period. It is an early-warning signal only: it cannot stop, quarantine or roll back file operations and does not cover private app data.
- **URL and domain checks:** local URL heuristics and domain blocklist matching are available. Optional online URL reputation lookup requires explicit confirmation before the full URL is sent to the configured provider.
- **Local DNS filtering:** optional user-enabled VPN service filters IPv4 UDP DNS using local domain lists and DNS-over-TLS forwarding. It does not inspect IPv6 DNS or application-encrypted DoH traffic.
- **Wi-Fi review:** checks the security properties Android exposes for the current Wi-Fi connection. It does not audit router firmware or other LAN devices.
- **Message fraud review:** analyzes only text the user explicitly pastes or shares. It does not read the SMS database or notification contents.
- **Bilge task routing:** Turkish commands are mapped to a fixed allow-list of existing Çeri actions. Optional on-device embedding classification can resolve supported ambiguous commands; Bilge does not generate chat, arbitrary code or unrestricted actions.
- **Bilge cloud knowledge retrieval:** the optional Bilgi Tabanı screen retrieves and ranks source passages from the HTTPS cloud API. It does not chat or make malware verdicts. The client API key is entered by the user and encrypted with Android Keystore; it is not bundled into the APK.
- **Scan telemetry:** reports throughput, CPU use, process PSS, selected worker count and buffer size. Worker count is recalculated during scanning every three seconds from available CPU cores, current available/total RAM, Android low-memory state, thermal status and power-saver state. The per-worker read buffer is sized at scan start; CPU frequency is not controlled by the app. Android safety signals take priority over maximum utilization.
- **Low-resource scan profile:** Android low-RAM devices or devices reporting up to 3 GiB total RAM use one background-priority hashing/YARA worker and a 4 MiB read buffer. YARA-X scans candidates up to 64 MiB; larger candidates still receive SHA-256 and known-hash checks, and the skipped YARA coverage is reported rather than treated as clean. This reduces scanner resource pressure but does not replace physical thermal, battery and stability testing.
- **Hash cache:** SQLite stores verified file hashes keyed by path and file metadata so unchanged files can avoid repeated full reads.
- **Background checks:** periodic work is scheduled through Android WorkManager; the operating system may defer or stop background work.

## Scan scheduling and screen-off behavior

Opening Çeri does not automatically launch a scan. When the user enables scheduled scanning, a quick check is queued on an approximately 12-hour WorkManager cadence; Android may defer scheduled work. A full deep scan is user-started in Çeri's dedicated special-use foreground service. This separation is intentional: Android 15+ limits background data-sync foreground services to six hours in a 24-hour period, while the VIA M4 deep scan has exceeded eight hours. User-started deep scans use a bounded partial wake lock so the CPU can continue while the screen is off; scheduled quick checks use a shorter bounded lock. Neither lock keeps the display awake or overrides thermal, battery, memory, operating-system or storage-permission limits.

## Threat data and detection limits

Çeri combines a user-imported SHA-256 list with a separately stored online feed. The currently configured online source is a **generic hash IOC feed**, not an independently validated Android-APK-only malware hash feed; it must not be described as Android malware coverage. It is third-party threat intelligence, not an independently certified or exhaustive malware database. Feed availability, freshness and quality depend on its publisher. A failed, stale or malformed update must not erase the last valid local database. A dedicated Android APK sample feed requires source-specific validation and server-side credentials; no API key is embedded in the APK.

The bundled YARA-X set currently contains 16 static Android capability-correlation rules plus one harmless engine self-test rule. These rules are not a broad malware-family signature library and are not independently lab-validated. The online hash/domain feeds do not currently deliver YARA rule updates: bundled rules change with an app release, while user-imported rules are validated locally before being stored. This avoids silently executing unverified remote rule content. Static capability matches do not constitute runtime behavior analysis. Legitimate apps can use the same capabilities, so a match asks for review rather than proving malicious behavior. A clean result does not guarantee that a file is safe. New, packed, modified or unlisted malware may evade static rules and known-hash matching.

## Scan scope

- Quick mode does not fully hash every ordinary photo, video, audio or document file. It prioritizes higher-risk file types and locations to reduce routine scan time.
- Deep mode fully hashes accessible shared-storage files, but it cannot override Android storage restrictions.
- Installed package visibility is subject to Android package visibility and permission rules.
- APKs copied into shared storage are scanned independently even when a corresponding installed system package is excluded.
- The app cannot inspect other apps' private data, protected system partitions, or inaccessible Android/data and Android/obb content.

## Important protection limitations

- Çeri is not system-wide on-access protection. Android does not provide ordinary apps with unrestricted kernel-level file interception or the ability to block all file opens.
- Download monitoring is opt-in, limited to accessible shared Download directories and supported candidate extensions while its foreground service is running. Android may stop the service.
- Post-install package review is asynchronous and cannot prevent installation.
- No dynamic malware sandbox or comprehensive runtime behavior monitor is included.
- DNS filtering is limited to IPv4 UDP DNS routed through the local VPN resolver; IPv6 DNS and app-encrypted DoH are outside its inspection scope.
- Wi-Fi checks do not inspect router firmware, connected LAN devices or all radio-layer attacks.
- Message review is user initiated and does not monitor private messages in the background.
- A YARA match, permission combination or URL heuristic can produce false positives. Review findings before taking action; quarantine is user-confirmed.

## Privacy

- Device file contents, installed-app inventories and message text are not uploaded by local scans.
- Network use is limited to threat-feed refresh, optional URL reputation requests after confirmation, and DNS-over-TLS while the user-enabled DNS filter is active.
- The online URL reputation feature sends the full URL only after a separate confirmation.
- API credentials, where configured, are stored using Android Keystore-backed encryption.

## Android permissions and distribution

The app requests permissions needed for shared-storage inspection, package visibility, notifications and optional foreground services/VPN. These are sensitive capabilities and require clear in-app disclosure and store-policy review. A successful signed AAB build does not guarantee acceptance by a distribution platform.

## Build and validation

- Gradle: 9.9.4
- Android Gradle Plugin: 9.4.0
- JDK: 17
- compileSdk / targetSdk: 37
- minSdk: 24

CI validates Kotlin unit tests, Android build outputs, signing/alignment checks and native YARA-X instrumentation tests. These checks verify build integrity and selected engine behavior; they do not establish malware-detection rates or physical-device compatibility. Physical-device testing is still required for storage access, thermal behavior, sustained scan throughput, shared-folder change alerts, download inspection and DNS filtering.

## Third-party threat-feed attribution

The configured public hash/domain feed is maintained outside this repository. Its upstream terms, attribution and license notices must remain available with redistributed feed data. Çeri's own source and rules are maintained separately.
