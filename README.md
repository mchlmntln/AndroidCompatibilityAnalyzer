# Android Compatibility Analyzer

Native Java Android diagnostic app (Android 11 / API 30+).

## Features
- Device ROM, verified boot, and kernel information
- Visible root indicators for common root implementations
- SELinux status and debugging settings
- Historical process exit reasons for **this app only**
- Import plain text Android log files and flag crash/termination patterns
- Share the resulting report through Android's share sheet

## Build APK
GitHub Actions runs **Build APK** automatically on each push and can be launched from the Actions tab. Open the successful workflow run and download **CompatibilityAnalyzer-APK** under Artifacts. Extract the ZIP to obtain app-debug.apk.

## Limitations
This utility provides diagnostics; it does not bypass banking-app integrity checks, remove root, or override game security restrictions. An ordinary Android app cannot directly access another app's private exit history. Root indicators may be hidden due to Android sandbox permissions. Imported log matches are heuristic and may relate to unrelated applications. This app does **not** perform Play Integrity attestation. Logs can contain private data: review reports before sharing.

## Source
Java + Android Gradle Plugin 8.7.3. No network permission or root access requested.
