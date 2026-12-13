# Çeri Android

**Çeri 1.3.0** is a sideloadable Android file-scanning utility for Android 7.0+ (API 24+) built with JDK 17 and Android SDK 37.

## Current capabilities

- Two scan profiles: **Quick** inventories every accessible file and fully hashes executable/installable formats, archives and common document formats; ordinary media/data files receive a short header check.
- **Deep** reads and SHA-256 hashes every accessible file.
- Persistent indexed SQLite hash cache with batched writes; unchanged files can reuse their verified hash after app updates without rereading their contents.
- Live throughput reporting in MB/s and files/s.
- A 2 MiB private read buffer per hash worker.
- Bounded parallel SHA-256 hashing: up to three workers on devices with at least three available CPU cores and 1.5 GiB reported RAM; lower-capacity devices use fewer workers. Directory traversal, SQLite cache access, and verdict recording remain serialized to protect scan integrity.
- Each hash worker uses a private read buffer of up to 16 MiB. The scan's buffer working set is kept below a 50% physical-RAM budget ceiling; it does not reserve or deliberately fill half of device memory.
- Live Çeri-process CPU and PSS memory telemetry, plus throughput and worker-count reporting.
- Mounted internal/shared external volume discovery, including SD cards and USB storage when Android exposes them.
- File-name/extension review hints and executable/archive header checks. These are triage signals, not malware verdicts.
- Post-install app review: Android install/update broadcasts queue a local WorkManager audit of declared permissions, accessibility services, debug/test flags, target API and exported components. Review/high-risk combinations can notify the user when notification permission is enabled. It does not block installation and is not a malware verdict.
- Installed-app security audit: explainable risk combinations across sensitive permissions, accessibility services, debug/test flags, old target API levels, exposed components, install source, and signing-certificate SHA-256 fingerprints.
- Native YARA-X scans APK/ZIP container files and selected inner entries (AndroidManifest, DEX, native libraries and assets) using local Android capability-correlation rules and user-imported `.yar` files. These are review signals, not malware verdicts; a harmless built-in marker validates the engine.
- Local URL heuristics, local domain-list matching, and optional Google Web Risk lookup. API key is encrypted with Android Keystore; full URL is sent only after user confirmation.
- A redesigned security-center dashboard with a one-touch Smart Scan, explainable protection modules, scan telemetry, and a separate advanced-tools area.
- Wi-Fi encryption/connectivity audit, user-directed local scam checks for message text that is pasted or explicitly shared, opt-in Download-folder monitoring for newly written APK/archive files, and opt-in IPv4/UDP DNS filter VPN using DNS-over-TLS plus recent high-confidence domain IOC feeds. Manual and online domain lists are kept separately.
- APK inspection: SHA-256 reputation match, ZIP/manifest/DEX presence, requested sensitive permissions, shared package-risk scoring, and signing-certificate SHA-256 fingerprint.
- Manual, user-confirmed APK quarantine into app-private storage; restore/export and delete controls.
- Online SHA-256 threat data refresh on launch when stale, on demand, and in the background once per day when network is available.
- Periodic background scans with a foreground notification. Android may still defer or stop background work based on system policy and foreground-service quotas.

## Threat database

Çeri combines two local lists:
1. A user-imported SHA-256 file (`threat-hashes.txt`).
2. An automatically refreshed online feed stored separately (`threat-hashes-online.txt`).

The online source is the public [ThreatCluster / Public-Feeds-IOCs hash feed](https://github.com/Jam0k/Public-Feeds-IOCs), which publishes recent high-confidence file hashes from a rolling 30-day window. Çeri uses only SHA-256 rows; MD5 and SHA-1 rows are ignored. The feed is updated at most daily and is checked for HTTPS, size, row format, generated date, minimum record count and drastic unexplained shrinkage. A failed refresh preserves the previous database. Attribution and the source repository's GPL-3.0 license notice are retained in the local database header.

The feed is third-party threat intelligence, not an independently certified antivirus signature set. False positives and missed threats are possible. A hash match identifies an exact file, not every modified variant.

## Scan profiles

Quick scan is the default for launch and scheduled background checks. It still walks the accessible storage tree, checks installed APKs, and fully hashes executable/installable formats, archives, PDF and common Office/document formats. For ordinary photos, videos, audio and other non-candidate files, it reads only a short header to detect common disguised executable/archive signatures. Those files are not fully hash-matched in Quick mode, so a known bad hash in an otherwise ordinary media/data file can be missed.

Deep scan is available from the main screen's scan-mode selector and fully SHA-256 hashes every accessible file. It can take hours on large storage devices. The SQLite cache is indexed by path and a file metadata fingerprint, and unchanged content hashes are reused. Installing an update with a different signing key requires uninstalling the old app and therefore removes its private cache; configure the repository signing secrets to keep the app signature stable between builds.

## Important limitations

- This is **not** real-time/on-access protection and does not replace Google Play Protect or a commercial mobile security product.
- Risk and YARA matches are explainable triage signals, not proof of malware. Post-install review is asynchronous and Android does not permit this app to block another app's installation. Download monitoring covers only accessible shared Download folders while its user-enabled foreground service is running; it is not system-wide on-access protection. No dynamic sandbox, kernel-level interception, or comprehensive behavioral analysis is included. The opt-in DNS filter covers IPv4 UDP DNS directed to its virtual resolver; it does not inspect IPv6 DNS or app-encrypted DoH traffic. The Wi-Fi check does not audit router firmware or other LAN devices. Message checks analyze only text the user explicitly pastes or shares; they do not read notification previews, access the SMS database, or block messages.
- SHA-256 detection only matches an exact known hash. New, packed, modified or unlisted malware may not match.
- File access is limited by Android. Other apps' private data and protected areas such as `Android/data` and `Android/obb` may be inaccessible even with broad shared-storage access.
- Background scheduling is controlled by Android and is not guaranteed to run at an exact time.
- User files, installed-app lists, and message previews are not uploaded. Internet access is used for threat feed updates, optional Google Web Risk URL lookups after confirmation, and DNS-over-TLS only while local DNS filtering is enabled.
- `MANAGE_EXTERNAL_STORAGE` is a sensitive Android permission. This build is intended for direct/sideload installation; distribution through an app store requires review of that store's policies.

## Build

The GitHub Actions workflow builds a debug APK for testing. If the permanent signing secrets are configured, the debug variant uses the stable Çeri key; otherwise Android's automatic debug key is used. A debug-signed APK cannot update an installation signed with a different key.

- Gradle: 9.9.4
- Android Gradle Plugin: 9.4.0
- JDK: 17
- compileSdk / targetSdk: 37

## Privacy and source attribution

- Threat intelligence source: [ThreatCluster public feeds](https://threatcluster.io/free-threat-intelligence-feeds)
- Feed mirror: [Jam0k/Public-Feeds-IOCs](https://github.com/Jam0k/Public-Feeds-IOCs)
- No device file content is transmitted.
