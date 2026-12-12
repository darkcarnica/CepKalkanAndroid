# Çeri Android

**Çeri 1.0.3** is a sideloadable Android file-scanning utility for Android 7.0+ (API 24+) built with JDK 17 and Android SDK 37.

## Current capabilities

- SHA-256 hashing of readable files in Android-visible shared storage and exposed installed-app APK paths.
- Hash cache to avoid rereading unchanged files; the scanner rechecks cached hashes against the current threat database on every scan.
- A 2 MiB reusable scan buffer.
- Mounted internal/shared external volume discovery, including SD cards and USB storage when Android exposes them.
- File-name/extension review hints and basic executable-content/header mismatch hints. These are triage signals, not malware verdicts.
- APK inspection: SHA-256 reputation match, ZIP/manifest/DEX presence, requested sensitive permissions, and signing-certificate SHA-256 fingerprint.
- Manual, user-confirmed APK quarantine into app-private storage; restore/export and delete controls.
- Online SHA-256 threat data refresh on launch when stale, on demand, and in the background once per day when network is available.
- Periodic background scans with a foreground notification. Android may still defer or stop background work based on system policy and foreground-service quotas.

## Threat database

Çeri combines two local lists:
1. A user-imported SHA-256 file (`threat-hashes.txt`).
2. An automatically refreshed online feed stored separately (`threat-hashes-online.txt`).

The online source is the public [ThreatCluster / Public-Feeds-IOCs hash feed](https://github.com/Jam0k/Public-Feeds-IOCs), which publishes recent high-confidence file hashes from a rolling 30-day window. Çeri uses only SHA-256 rows; MD5 and SHA-1 rows are ignored. The feed is updated at most daily and is checked for HTTPS, size, row format, generated date, minimum record count and drastic unexplained shrinkage. A failed refresh preserves the previous database. Attribution and the source repository's GPL-3.0 license notice are retained in the local database header.

The feed is third-party threat intelligence, not an independently certified antivirus signature set. False positives and missed threats are possible. A hash match identifies an exact file, not every modified variant.

## Important limitations

- This is **not** real-time/on-access protection and does not replace Google Play Protect or a commercial mobile security product.
- There is no YARA engine, heuristic malware classifier, dynamic sandbox, network traffic inspection, or behavioral analysis in this version.
- SHA-256 detection only matches an exact known hash. New, packed, modified or unlisted malware may not match.
- File access is limited by Android. Other apps' private data and protected areas such as `Android/data` and `Android/obb` may be inaccessible even with broad shared-storage access.
- Background scheduling is controlled by Android and is not guaranteed to run at an exact time.
- The app does not upload user files or scan contents to a server. Internet access is used to download the public hash list only.
- `MANAGE_EXTERNAL_STORAGE` is a sensitive Android permission. This build is intended for direct/sideload installation; distribution through an app store requires review of that store's policies.

## Build

The GitHub Actions workflow builds a debug APK for testing. If the permanent signing secrets are configured, the debug variant uses the stable Çeri key; otherwise Android's automatic debug key is used. A debug-signed APK cannot update an installation signed with a different key.

- Gradle: 9.6.0
- Android Gradle Plugin: 9.4.0
- JDK: 17
- compileSdk / targetSdk: 37

## Privacy and source attribution

- Threat intelligence source: [ThreatCluster public feeds](https://threatcluster.io/free-threat-intelligence-feeds)
- Feed mirror: [Jam0k/Public-Feeds-IOCs](https://github.com/Jam0k/Public-Feeds-IOCs)
- No device file content is transmitted.
