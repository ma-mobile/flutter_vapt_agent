# Flutter VAPT Agent

A Node.js tool for assessing Flutter Android and iOS projects. It scans source and configuration for potential security issues, checks resolved Pub dependencies against OSV, and generates a PDF and JSON report. It also exposes tools through an MCP server.

Checks include secrets, storage, SQL, cryptography, network and WebView configuration, Android and iOS settings, logging, and release hardening. Dart source uses the Dart analyzer AST to recognize string constants passed as `FlutterSecureStorage` key names; those labels are not treated as hardcoded credentials. The root `test` and `integration_test` folders are excluded from source scanning.

Token log findings are excluded when a direct `kDebugMode` branch with a recognized Flutter import guards the log call. Other sensitive logs and conditions the scanner cannot establish as debug-only remain subject to review. Debug logs can still expose credentials; use test accounts and protect the logs.

Root/jailbreak review is reported separately for Android and iOS when platform project files are present. It recognizes selected Dart package APIs and native RootBeer/IOSSecuritySuite calls, not imports alone. Custom, indirect, or unsupported checks may be missed; detected calls do not prove that protection runs or cannot be bypassed.

## Setup

Install Node.js/npm and Dart SDK 3.9 or newer (included with compatible Flutter SDKs). From this repository's root, install the Node.js dependencies and prepare the Dart AST helper:

```powershell
cd .\flutter-vapt-agent
npm install
cd .\tools\dart_analyzer
dart pub get
cd ..\..
```

The target must be a local Flutter project. Dependency scanning uses `pubspec.lock` and queries OSV.dev, so internet access may be required.

## Method 1: Local UI

From the repository root, start the UI:

```powershell
cd .\flutter-vapt-agent
npm run ui
```

1. Open `http://127.0.0.1:4318`.
2. Enter the absolute project folder path, for example `C:\PAL.NG.MobileApplication.SeafarerPortal`.
3. Select **Start scan**. View the summary and download the PDF or JSON report when the scan finishes.

The UI listens only on localhost but does not authenticate local users. Run it only on a trusted machine. Press Ctrl+C in the terminal to stop it.

## Method 2: Command line

In PowerShell, use the following example, replacing the project path if needed:

```powershell
cd C:\flutter_vapt_agent\flutter-vapt-agent
node src/index.js --cli scan --project <project_local_path>
```

Quote paths containing spaces. The command prints a scan summary and the PDF location. An optional `--out <directory>` changes where the CLI writes the PDF and `latest.json`.

CLI scan progress is shown on standard error as completed scan stages, not an estimate of elapsed time. The percentage reaches 100% before the PDF is generated; use `--no-progress` to hide these messages.

## Reports

By default, both methods save reports inside the scanned project:

- `vapt-report\<ProjectName>_vapt_report.pdf` — findings, separately listed Flutter false positives, pre-release checklist, and MASVS coverage.
- `vapt-report\latest.json` — full scan data.
- `.vapt\reports\latest.json` — a copy used by MCP governance tools.

The PDF checklist uses **Passed**, **Partially Passed**, and **Failed** as scan indicators, not proof of security. MASVS coverage shows which controls have automated indicators, related findings, and manual tests. Known false-positive matches are listed separately and excluded from normal findings and the security gate; review them in context.

Static results require manual verification and do not replace runtime, API, or backend security testing. Review reported scanner errors, including dependency-scan errors.

## Other integrations

The CLI also supports `--cli baseline` and `--cli gate` for baseline comparisons and security gates. The gate writes additional outputs such as `summary.md`, `gate.json`, and `manual-test-plan.md`.

Run `npm start` to start the MCP server over standard input/output for use by a configured MCP client.
