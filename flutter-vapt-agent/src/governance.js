
import * as z from "zod/v4";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { parseArgs } from "node:util";
import YAML from "yaml";
import { writePdfReport } from "./pdf-report.js";
import { FLUTTER_FP_REFERENCE } from "./utils.js";

/* ================================================================== */
/* GOVERNANCE: policy, MASVS mapping, fingerprints, triage, gate,      */
/* baseline comparison, manual test plan                               */
/* ================================================================== */

const VAPT_DIR = ".vapt";
const SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const CONFIDENCES = ["LOW", "MEDIUM", "HIGH"];
const TRIAGE_STATUSES = ["confirmed", "false_positive", "accepted_risk"];

const sevRank = s => Math.max(0, SEVERITIES.indexOf(s));
const confRank = c => Math.max(0, CONFIDENCES.indexOf(c));

/* ------------------------------------------------------------------ */
/* 1. POLICY (the "agreed rules" for the security gate)                */
/* ------------------------------------------------------------------ */

const DEFAULT_POLICY = {
  failOnSeverity: ["CRITICAL", "HIGH"],
  // untriaged findings: "block" = treated as blocking until a developer triages
  // them; "warn" = only confirmed findings block.
  untriaged: "block",
  // untriaged findings below this confidence only warn, never block.
  minConfidence: "MEDIUM",
  failOnNew: false,
  newFindingMinSeverity: "MEDIUM",
  failOnScanError: true,
  excludePathPatterns: ["\\.g\\.dart$", "\\.freezed\\.dart$"],
  maxAcceptedRiskDays: 90
};

async function loadPolicy(root) {
  const file = path.join(root, VAPT_DIR, "policy.yaml");
  let user = {};
  let source = "built-in defaults";
  try {
    user = YAML.parse(await readFile(file, "utf8")) ?? {};
    source = path.relative(root, file);
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw new Error(`Could not parse ${VAPT_DIR}/policy.yaml: ${error.message}`);
    }
  }
  const policy = { ...DEFAULT_POLICY, ...user };

  if (!Array.isArray(policy.failOnSeverity) ||
      policy.failOnSeverity.some(s => !SEVERITIES.includes(s))) {
    throw new Error(`policy.failOnSeverity must be a list of: ${SEVERITIES.join(", ")}`);
  }
  if (!["block", "warn"].includes(policy.untriaged)) {
    throw new Error("policy.untriaged must be 'block' or 'warn'");
  }
  if (!CONFIDENCES.includes(policy.minConfidence)) {
    throw new Error(`policy.minConfidence must be one of: ${CONFIDENCES.join(", ")}`);
  }
  if (!SEVERITIES.includes(policy.newFindingMinSeverity)) {
    throw new Error("policy.newFindingMinSeverity is not a valid severity");
  }
  for (const pattern of policy.excludePathPatterns) {
    try { new RegExp(pattern); } catch {
      throw new Error(`policy.excludePathPatterns contains an invalid regex: ${pattern}`);
    }
  }
  return { ...policy, source };
}

/* ------------------------------------------------------------------ */
/* 2. OWASP MASVS v2 MAPPING                                           */
/* ------------------------------------------------------------------ */

const MASVS_CONTROLS = {
  "MASVS-STORAGE-1": "The app securely stores sensitive data.",
  "MASVS-STORAGE-2": "The app prevents leakage of sensitive data.",
  "MASVS-CRYPTO-1": "The app employs current strong cryptography and uses it correctly.",
  "MASVS-CRYPTO-2": "The app performs key management according to best practices.",
  "MASVS-AUTH-1": "The app uses secure authentication and authorization protocols.",
  "MASVS-AUTH-2": "The app performs local authentication securely.",
  "MASVS-AUTH-3": "The app secures sensitive operations with additional authentication.",
  "MASVS-NETWORK-1": "The app secures all network traffic according to current best practices.",
  "MASVS-NETWORK-2": "The app performs identity pinning for endpoints under the developer's control.",
  "MASVS-PLATFORM-1": "The app uses IPC mechanisms securely.",
  "MASVS-PLATFORM-2": "The app uses WebViews securely.",
  "MASVS-PLATFORM-3": "The app uses the user interface securely.",
  "MASVS-CODE-1": "The app requires an up-to-date platform version.",
  "MASVS-CODE-2": "The app has a mechanism for enforcing app updates.",
  "MASVS-CODE-3": "The app only uses software components without known vulnerabilities.",
  "MASVS-CODE-4": "The app validates and sanitizes all untrusted inputs.",
  "MASVS-RESILIENCE-1": "The app validates the integrity of the platform.",
  "MASVS-RESILIENCE-2": "The app implements anti-tampering mechanisms.",
  "MASVS-RESILIENCE-3": "The app implements anti-static analysis mechanisms.",
  "MASVS-RESILIENCE-4": "The app implements anti-dynamic analysis techniques.",
  "MASVS-PRIVACY-1": "The app minimizes access to sensitive data and resources.",
  "MASVS-PRIVACY-2": "The app prevents identification of the user.",
  "MASVS-PRIVACY-3": "The app is transparent about data collection and usage.",
  "MASVS-PRIVACY-4": "The app offers user control over their data."
};

// Order matters: first match wins, so specific rules come first.
const MASVS_RULES = [
  { match: /pinning/i, controls: ["MASVS-NETWORK-2"] },
  { match: /hardcoded|private key|embedded secret/i, controls: ["MASVS-CRYPTO-2", "MASVS-STORAGE-1"] },
  { match: /dependency/i, controls: ["MASVS-CODE-3"] },
  { match: /not detected in pipeline/i, controls: ["MASVS-CODE-3"] },
  { match: /certificate validation|tls|cleartext|insecure http|arbitrary network|network endpoint/i, controls: ["MASVS-NETWORK-1"] },
  { match: /md5|sha-1|ecb|non-cryptographic random/i, controls: ["MASVS-CRYPTO-1"] },
  { match: /application logs|request data logging/i, controls: ["MASVS-STORAGE-2"] },
  { match: /backup|clipboard/i, controls: ["MASVS-STORAGE-2"] },
  { match: /sharedpreferences|hive|local file|database|sqlite|preferences/i, controls: ["MASVS-STORAGE-1"] },
  { match: /webview/i, controls: ["MASVS-PLATFORM-2"] },
  { match: /deep-link/i, controls: ["MASVS-PLATFORM-1", "MASVS-CODE-4"] },
  { match: /intent filter|exported/i, controls: ["MASVS-PLATFORM-1"] },
  { match: /screenshot|app lifecycle/i, controls: ["MASVS-PLATFORM-3"] },
  { match: /token refresh|logout|session invalidation/i, controls: ["MASVS-AUTH-1"] },
  { match: /analytics|crash reporting/i, controls: ["MASVS-PRIVACY-1"] },
  { match: /root detection|jailbreak/i, controls: ["MASVS-RESILIENCE-1"] },
  { match: /emulator|debugger detection/i, controls: ["MASVS-RESILIENCE-4"] },
  { match: /debuggable/i, controls: ["MASVS-RESILIENCE-4"] },
  { match: /obfuscat|minif|shrink|split debug/i, controls: ["MASVS-RESILIENCE-3"] }
];

// Controls where at least one scanner produces indicators. These are presence
// checks, not proof of compliance.
const STATIC_COVERAGE = new Set([
  "MASVS-STORAGE-1", "MASVS-STORAGE-2", "MASVS-CRYPTO-1", "MASVS-CRYPTO-2",
  "MASVS-AUTH-1", "MASVS-NETWORK-1", "MASVS-NETWORK-2", "MASVS-PLATFORM-1",
  "MASVS-PLATFORM-2", "MASVS-PLATFORM-3", "MASVS-CODE-3", "MASVS-CODE-4",
  "MASVS-RESILIENCE-1", "MASVS-RESILIENCE-3", "MASVS-RESILIENCE-4", "MASVS-PRIVACY-1"
]);

function mapToMasvs(finding) {
  const title = String(finding.title ?? "");
  for (const rule of MASVS_RULES) {
    if (rule.match.test(title)) return rule.controls;
  }
  return [`MASVS-${String(finding.masvsCategory ?? "CODE").toUpperCase()}`];
}

/* ------------------------------------------------------------------ */
/* Findings: stable fingerprints + consolidated report                 */
/* ------------------------------------------------------------------ */

// Fingerprint ignores line numbers so a finding keeps its identity when code
// above it moves. Same title/file/match repeated in one file gets an occurrence
// index.
function addFingerprints(findings, scanType) {
  const seen = new Map();
  return findings.map(finding => {
    const base = [scanType, finding.title, finding.file ?? "", finding.matchKey ?? ""].join("|");
    const n = (seen.get(base) ?? 0) + 1;
    seen.set(base, n);
    const { matchKey, ...rest } = finding;
    return {
      ...rest,
      scanType,
      fingerprint: createHash("sha256").update(`${base}|${n}`).digest("hex").slice(0, 16)
    };
  });
}

function dependencyResultToScan(payload) {
  const findings = [];
  for (const pkg of payload.results ?? []) {
    for (const vuln of pkg.vulnerabilities ?? []) {
      const fixed = vuln.fixedVersions ?? [];
      findings.push({
        title: `Vulnerable dependency: ${pkg.package}@${pkg.version} (${vuln.id})`,
        severity: vuln.severity ?? "UNKNOWN",
        file: "pubspec.lock",
        line: null,
        evidence: vuln.summary ?? "No summary available",
        recommendation: fixed.length
          ? `Upgrade ${pkg.package} to ${fixed.join(" or ")} and re-run the scan.`
          : "No fixed version listed. Assess reachability, apply mitigations or replace the package.",
        confidence: "HIGH",
        masvsCategory: "CODE",
        matchKey: vuln.id,
        references: vuln.references ?? []
      });
    }
  }
  return { scanType: "scan_dependencies", status: "COMPLETED", findings };
}

// Concerns the Flutter team documents as false positives from scanners built for other platforms.
// requiresPackage limits a rule to projects whose pubspec.yaml uses a matching plugin.
const KNOWN_FALSE_POSITIVES = [
  { id: "FP-FORTIFY", pattern: /fortif|_chk\b/i, reason: "Dart code does not call libc functions directly; all access goes through the Dart standard library." },
  { id: "FP-RELRO", pattern: /\bRELRO\b/i, reason: "Dart does not use the PLT/GOT. Its pool pointer lives at a randomized location, so RELRO does not apply." },
  { id: "FP-STACK-CANARY", pattern: /stack canar|canary/i, reason: "Dart has no stack-allocated arrays and pure Dart is memory-safe; canaries only matter for native code." },
  { id: "FP-INSECURE-LIBC-API", pattern: /\b_?(?:sscanf|strlen|fopen)\b/i, reason: "Scanners match function names in third-party code; occurrences cannot be attributed to the standard library calls." },
  { id: "FP-MALLOC", pattern: /\b_?malloc\b.*\bcalloc\b|\bcalloc\b.*\b_?malloc\b/i, reason: "Using malloc is not automatically a vulnerability; replacing all malloc calls with calloc is not appropriate." },
  { id: "FP-IOS-RPATH", pattern: /@rpath|runpath search path|LD_RUNPATH_SEARCH_PATHS/i, reason: "Flutter uses the default @executable_path/Frameworks. Attackers cannot swap frameworks on a sandboxed device, and code signing would block it." },
  { id: "FP-CBC-PKCS", pattern: /CBC.*PKCS[57]|PKCS[57].*CBC/i, reason: "Reported for ExoPlayer's HLS Aes128DataSource; HLS DRM encryption is not a vulnerability affecting user data." },
  {
    id: "FP-EXTERNAL-STORAGE",
    pattern: /(?:read|write)[/ ,a-z]*external storage|(?:READ|WRITE)_EXTERNAL_STORAGE/i,
    requiresPackage: /^\s+(?:image_picker|file_picker|camera|video_player|photo_manager|image_gallery_saver)\w*:/m,
    reason: "Image/file picker and camera plugins read local storage by design; this is their purpose, not a vulnerability."
  },
  { id: "FP-FILE-DELETE", pattern: /file\.?\s*delete\b/i, requiresPackage: /^\s+camera\w*:/m, reason: "Deleting temporary camera files recorded by the user on their own device carries no actual risk." },
  { id: "FP-NX-BIT", pattern: /\bNX bit\b|noexecstack/i, obsolete: true, reason: "Fixed in current Dart and Flutter releases (the gnustack segment is emitted). Upgrade to the latest stable if you still see it." }
];

function classifyFalsePositive(finding, pubspec) {
  const text = `${finding.title ?? ""} ${finding.description ?? ""} ${finding.evidence ?? ""}`;
  for (const rule of KNOWN_FALSE_POSITIVES) {
    if (!rule.pattern.test(text)) continue;
    if (rule.requiresPackage && !rule.requiresPackage.test(pubspec)) continue;
    return { ruleId: rule.id, reason: rule.reason, obsolete: Boolean(rule.obsolete), reference: FLUTTER_FP_REFERENCE };
  }
  return null;
}

function consolidate(root, results, pubspec = "") {
  const scanErrors = [];
  let findings = [];
  for (const result of results) {
    if (!result || result.status !== "COMPLETED") {
      scanErrors.push({
        scanType: result?.scanType ?? "unknown",
        error: result?.error ?? "Scan did not complete"
      });
      continue;
    }
    findings.push(...addFingerprints(result.findings ?? [], result.scanType));
  }

  findings = findings
    .map(finding => {
      const controls = mapToMasvs(finding);
      return { ...finding, masvsControls: controls, owaspControl: controls.join(", ") };
    })
    .sort((a, b) =>
      sevRank(b.severity) - sevRank(a.severity) ||
      String(a.file ?? "").localeCompare(String(b.file ?? "")) ||
      (a.line ?? 0) - (b.line ?? 0));

  const falsePositives = [];
  findings = findings.filter(finding => {
    const fp = classifyFalsePositive(finding, pubspec);
    if (!fp) return true;
    falsePositives.push({ ...finding, falsePositive: fp });
    return false;
  });

  const severitySummary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  const perControl = {};
  for (const finding of findings) {
    if (Object.hasOwn(severitySummary, finding.severity)) severitySummary[finding.severity]++;
    for (const control of finding.masvsControls) perControl[control] = (perControl[control] ?? 0) + 1;
  }

  const manualByControl = {};
  for (const test of MANUAL_TESTS) {
    for (const control of test.masvs) (manualByControl[control] ??= []).push(test.id);
  }

  const masvsCoverage = Object.entries(MASVS_CONTROLS).map(([control, description]) => ({
    control,
    description,
    automatedIndicators: STATIC_COVERAGE.has(control),
    findings: perControl[control] ?? 0,
    manualTests: manualByControl[control] ?? []
  }));

  return {
    schemaVersion: 1,
    scanType: "Flutter VAPT consolidated report",
    status: scanErrors.length ? "COMPLETED_WITH_ERRORS" : "COMPLETED",
    generatedAt: new Date().toISOString(),
    projectPath: root,
    scansRun: results.map(r => ({ scanType: r?.scanType ?? "unknown", status: r?.status ?? "UNKNOWN" })),
    scanErrors,
    totalFindings: findings.length,
    totalFalsePositives: falsePositives.length,
    severitySummary,
    masvsSummary: perControl,
    masvsCoverage,
    findings,
    falsePositives,
    limitations: [
      "Static analysis produces indicators, not proof of exploitability.",
      "MASVS controls with no automated indicators need manual or runtime testing.",
      "See the manual test plan for checks static scanning cannot perform."
    ]
  };
}

/* ------------------------------------------------------------------ */
/* 6. TRIAGE (confirmed / false_positive / accepted_risk)              */
/* ------------------------------------------------------------------ */

const triagePath = root => path.join(root, VAPT_DIR, "triage.yaml");

async function loadTriage(root) {
  try {
    const data = YAML.parse(await readFile(triagePath(root), "utf8"));
    return { findings: data?.findings ?? {} };
  } catch (error) {
    if (error.code === "ENOENT") return { findings: {} };
    throw new Error(`Could not parse ${VAPT_DIR}/triage.yaml: ${error.message}`);
  }
}

async function setTriage(root, entry, policy, now = new Date()) {
  if (!TRIAGE_STATUSES.includes(entry.status)) {
    throw new Error(`status must be one of: ${TRIAGE_STATUSES.join(", ")}`);
  }
  if (!entry.reviewer?.trim()) throw new Error("reviewer is required.");
  if (!entry.reason || entry.reason.trim().length < 10) {
    throw new Error("reason is required (at least 10 characters) so the decision can be reviewed later.");
  }

  const record = {
    status: entry.status,
    reason: entry.reason.trim(),
    reviewer: entry.reviewer.trim(),
    reviewedAt: now.toISOString(),
    title: entry.title,
    file: entry.file
  };
  if (entry.ticket) record.ticket = entry.ticket;

  if (entry.status === "accepted_risk") {
    const expires = Date.parse(entry.expiresAt ?? "");
    if (!Number.isFinite(expires) || expires <= now.getTime()) {
      throw new Error("accepted_risk requires expiresAt as a future date (YYYY-MM-DD).");
    }
    const maxMs = policy.maxAcceptedRiskDays * 86400000;
    if (expires - now.getTime() > maxMs) {
      throw new Error(`accepted_risk cannot last longer than ${policy.maxAcceptedRiskDays} days under the current policy.`);
    }
    record.expires = new Date(expires).toISOString().slice(0, 10);
  }

  const triage = await loadTriage(root);
  triage.findings[entry.fingerprint] = record;
  await mkdir(path.join(root, VAPT_DIR), { recursive: true });
  await writeFile(triagePath(root), YAML.stringify({ findings: triage.findings }));
  return record;
}

function applyTriage(findings, triage, now = new Date()) {
  const known = new Set();
  const expiredAcceptances = [];
  const result = findings.map(finding => {
    known.add(finding.fingerprint);
    const entry = triage.findings?.[finding.fingerprint];
    let triageStatus = "untriaged";
    if (entry) {
      if (entry.status === "accepted_risk") {
        if (entry.expires && Date.parse(entry.expires) > now.getTime()) {
          triageStatus = "accepted_risk";
        } else {
          expiredAcceptances.push(finding.fingerprint);
        }
      } else if (entry.status === "confirmed" || entry.status === "false_positive") {
        triageStatus = entry.status;
      }
    }
    return { ...finding, triageStatus, triage: entry ?? null };
  });
  const staleTriage = Object.keys(triage.findings ?? {}).filter(fp => !known.has(fp));
  return { findings: result, staleTriage, expiredAcceptances };
}

/* ------------------------------------------------------------------ */
/* 3. BEFORE / AFTER COMPARISON                                        */
/* ------------------------------------------------------------------ */

const brief = f => ({
  fingerprint: f.fingerprint,
  severity: f.severity,
  confidence: f.confidence,
  title: f.title,
  file: f.file,
  line: f.line,
  masvsControls: f.masvsControls,
  recommendation: f.recommendation,
  triageStatus: f.triageStatus
});

function compareReports(baseline, current) {
  for (const [label, report] of [["baseline", baseline], ["current", current]]) {
    if (!Array.isArray(report?.findings) || report.findings.some(f => !f.fingerprint)) {
      throw new Error(`The ${label} report has no fingerprints. Re-run run_all_scans to regenerate it.`);
    }
  }
  const before = new Map(baseline.findings.map(f => [f.fingerprint, f]));
  const after = new Map(current.findings.map(f => [f.fingerprint, f]));

  const fixed = [];
  const introduced = [];
  const unchanged = [];
  const severityChanged = [];

  for (const [fp, f] of before) if (!after.has(fp)) fixed.push(brief(f));
  for (const [fp, f] of after) {
    const old = before.get(fp);
    if (!old) introduced.push(brief(f));
    else {
      unchanged.push(brief(f));
      if (old.severity !== f.severity) {
        severityChanged.push({ ...brief(f), from: old.severity, to: f.severity });
      }
    }
  }

  const baseScans = new Set((baseline.scansRun ?? []).filter(s => s.status === "COMPLETED").map(s => s.scanType));
  const currScans = new Set((current.scansRun ?? []).filter(s => s.status === "COMPLETED").map(s => s.scanType));
  const caveats = [];
  const onlyBase = [...baseScans].filter(s => !currScans.has(s));
  const onlyCurr = [...currScans].filter(s => !baseScans.has(s));
  if (onlyBase.length) caveats.push(`Scanners that completed in the baseline but not now (their fixed findings may be false "fixes"): ${onlyBase.join(", ")}`);
  if (onlyCurr.length) caveats.push(`Scanners that are new since the baseline (their findings appear as "introduced"): ${onlyCurr.join(", ")}`);

  const bySeverity = {};
  for (const sev of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]) {
    bySeverity[sev] = {
      fixed: fixed.filter(f => f.severity === sev).length,
      introduced: introduced.filter(f => f.severity === sev).length
    };
  }

  return {
    baselineGeneratedAt: baseline.generatedAt ?? null,
    currentGeneratedAt: current.generatedAt ?? null,
    summary: {
      baselineTotal: baseline.findings.length,
      currentTotal: current.findings.length,
      fixed: fixed.length,
      introduced: introduced.length,
      unchanged: unchanged.length,
      severityChanged: severityChanged.length
    },
    bySeverity,
    fixed,
    introduced,
    severityChanged,
    caveats
  };
}

/* ------------------------------------------------------------------ */
/* 1. SECURITY GATE                                                    */
/* ------------------------------------------------------------------ */

function evaluateGate(report, triaged, policy, comparison = null) {
  const failSet = new Set(policy.failOnSeverity);
  const patterns = policy.excludePathPatterns.map(p => new RegExp(p));
  const newFingerprints = new Set((comparison?.introduced ?? []).map(f => f.fingerprint));
  const blocking = [];
  const warnings = [];
  const waived = [];

  for (const finding of triaged.findings) {
    const normalizedFile = String(finding.file ?? "").replaceAll("\\", "/");

    if (patterns.some(re => re.test(normalizedFile))) {
      waived.push({ ...brief(finding), reason: "excluded by policy path pattern" });
      continue;
    }
    if (finding.triageStatus === "false_positive") {
      waived.push({ ...brief(finding), reason: `false positive: ${finding.triage?.reason}` });
      continue;
    }
    if (finding.triageStatus === "accepted_risk") {
      waived.push({ ...brief(finding), reason: `accepted risk until ${finding.triage?.expires}: ${finding.triage?.reason}` });
      continue;
    }

    if (failSet.has(finding.severity)) {
      if (finding.triageStatus === "confirmed") {
        blocking.push({ ...brief(finding), reason: "confirmed by reviewer" });
      } else if (policy.untriaged === "block" && confRank(finding.confidence) >= confRank(policy.minConfidence)) {
        blocking.push({ ...brief(finding), reason: "untriaged; triage it as false_positive or accepted_risk, or fix it" });
      } else {
        warnings.push({
          ...brief(finding),
          reason: policy.untriaged === "warn"
            ? "untriaged (policy only blocks confirmed findings)"
            : "untriaged; confidence below the policy threshold"
        });
      }
    } else if (policy.failOnNew && newFingerprints.has(finding.fingerprint) &&
               sevRank(finding.severity) >= sevRank(policy.newFindingMinSeverity)) {
      blocking.push({ ...brief(finding), reason: "new since baseline" });
    }
  }

  const notes = [];
  if (report.scanErrors?.length) {
    notes.push(`${report.scanErrors.length} scanner(s) failed: ${report.scanErrors.map(e => e.scanType).join(", ")}`);
  }
  const scanErrorBlock = policy.failOnScanError && report.scanErrors?.length > 0;
  if (triaged.expiredAcceptances.length) notes.push(`${triaged.expiredAcceptances.length} accepted-risk entries have expired and count as untriaged.`);
  if (triaged.staleTriage.length) notes.push(`${triaged.staleTriage.length} triage entries no longer match any finding and can be removed.`);

  const fail = blocking.length > 0 || scanErrorBlock;
  return {
    decision: fail ? "FAIL" : "PASS",
    exitCode: fail ? 1 : 0,
    failedBecauseOfScanErrors: scanErrorBlock,
    counts: { blocking: blocking.length, warnings: warnings.length, waived: waived.length },
    policy: {
      source: policy.source,
      failOnSeverity: policy.failOnSeverity,
      untriaged: policy.untriaged,
      minConfidence: policy.minConfidence,
      failOnNew: policy.failOnNew,
      failOnScanError: policy.failOnScanError
    },
    blocking,
    warnings,
    waived,
    scanErrors: report.scanErrors ?? [],
    notes
  };
}

/* ------------------------------------------------------------------ */
/* 5. MANUAL TEST GUIDANCE                                             */
/* ------------------------------------------------------------------ */

// Use only on builds and backends you are authorised to test, pointed at a
// test/UAT environment with approved test accounts.
const MANUAL_TESTS = [
  {
    id: "MT-01", title: "Certificate pinning bypass resistance", masvs: ["MASVS-NETWORK-2", "MASVS-NETWORK-1"],
    always: true, triggers: /pinning|certificate|tls/i, tools: ["Burp Suite", "objection / Frida"],
    steps: [
      "Install the Burp CA on a test device and route the UAT build through the proxy.",
      "Log in and run one sensitive flow. The app should refuse to connect, not fall back to plain behaviour.",
      "With authorisation, attempt runtime unpinning and record how much effort it took.",
      "Confirm a backup pin exists and the certificate rotation procedure is documented."
    ],
    pass: "Traffic is not readable through the proxy without instrumentation, and errors reveal no sensitive detail."
  },
  {
    id: "MT-02", title: "Root / jailbreak detection resistance", masvs: ["MASVS-RESILIENCE-1"],
    always: true, triggers: /root|jailbreak/i, tools: ["Magisk test device or jailbroken test device"],
    steps: [
      "Run the release build on a rooted (Android) or jailbroken (iOS) test device.",
      "Record whether the app blocks, warns, or silently continues.",
      "Try common hiding techniques and note whether detection is enforced server-side or only in the client."
    ],
    pass: "Behaviour matches the agreed policy, and the decision is not trivially defeated by a client-only check."
  },
  {
    id: "MT-03", title: "Sensitive data at rest on a real device", masvs: ["MASVS-STORAGE-1"],
    always: true, triggers: /sharedpreferences|hive|local file|database|sqlite|preferences|hardcoded/i,
    tools: ["adb", "rooted or debuggable test device", "iOS backup / container inspection"],
    steps: [
      "Log in, use the app normally, then log out.",
      "Inspect the app data directory: shared_prefs, databases, files, caches and any Hive boxes.",
      "On iOS inspect the app container and Keychain item accessibility.",
      "Search for tokens, passwords, OTPs and PII in plaintext."
    ],
    pass: "No credentials or PII in plaintext; sensitive databases are encrypted; logout leaves no session data behind."
  },
  {
    id: "MT-04", title: "Token invalidation after logout", masvs: ["MASVS-AUTH-1"],
    always: true, triggers: /logout|token refresh|session invalidation/i, tools: ["Burp Suite (Repeater)"],
    steps: [
      "Capture an authenticated request and its bearer/refresh token through the proxy.",
      "Log out in the app.",
      "Replay the captured request, and a refresh request, with the old tokens."
    ],
    pass: "Both replays are rejected (401/403) and the server reports the session as revoked."
  },
  {
    id: "MT-05", title: "Cross-user authorisation (IDOR)", masvs: ["MASVS-AUTH-1", "MASVS-CODE-4"],
    always: true, triggers: /authoriz|session/i, tools: ["Burp Suite", "two approved test accounts"],
    steps: [
      "Capture requests as account A that reference object IDs, user IDs or account numbers.",
      "Replay them with account B's token, and with account A's token but B's IDs.",
      "Repeat for read, update and delete actions."
    ],
    pass: "Every cross-account attempt returns 403/404 with no data from the other account."
  },
  {
    id: "MT-06", title: "OTP abuse, replay and rate limiting", masvs: ["MASVS-AUTH-1", "MASVS-AUTH-3"],
    always: true, triggers: /otp|token refresh/i, tools: ["Burp Suite (Repeater / Intruder with low limits)"],
    steps: [
      "Capture the OTP request and the OTP verify request.",
      "Replay the request-OTP call repeatedly; check throttling per account, device and IP.",
      "Reuse a valid OTP after it succeeded and after it expired; try wrong codes beyond the attempt limit.",
      "Confirm the OTP is never returned in a response body or logged client-side."
    ],
    pass: "Requests are throttled, OTPs are single-use and expiring, lockout works, nothing leaks in responses."
  },
  {
    id: "MT-07", title: "Biometric and NFC behaviour on hardware", masvs: ["MASVS-AUTH-2"],
    always: true, triggers: /biometric|nfc/i, tools: ["Physical devices (Android + iOS)"],
    steps: [
      "Verify biometric auth gates a keystore/keychain-backed secret, not just a UI check.",
      "Enrol a new fingerprint/face and confirm the protected secret is invalidated where required.",
      "Test the fallback path (PIN) and the failure/lockout behaviour.",
      "For NFC, send malformed or unexpected payloads and confirm the app handles them safely."
    ],
    pass: "Local auth cannot be skipped by hooking a UI callback, and malformed NFC input does not crash or bypass checks."
  },
  {
    id: "MT-08", title: "Screenshot, app-switcher and clipboard exposure", masvs: ["MASVS-PLATFORM-3", "MASVS-STORAGE-2"],
    always: true, triggers: /screenshot|lifecycle|clipboard/i, tools: ["Physical devices"],
    steps: [
      "Open each screen showing sensitive data and try a screenshot and screen recording (Android).",
      "Send the app to the background and inspect the app-switcher preview (iOS and Android).",
      "Copy from sensitive fields and check what remains on the clipboard."
    ],
    pass: "Sensitive screens are blocked or obscured, and secrets are not left on the clipboard."
  },
  {
    id: "MT-09", title: "Deep links and exported components", masvs: ["MASVS-PLATFORM-1", "MASVS-CODE-4"],
    always: false, triggers: /deep-link|intent filter|exported/i, tools: ["adb", "xcrun simctl"],
    steps: [
      "List exported activities, services and receivers from the installed package.",
      "Fire each registered scheme/host with missing, malformed, oversized and unexpected parameters, both logged in and logged out.",
      "Check for auth bypass, unvalidated redirects and crashes."
    ],
    pass: "Handlers validate scheme, host and parameters; unauthenticated links never reach protected screens."
  },
  {
    id: "MT-10", title: "WebView navigation and bridges", masvs: ["MASVS-PLATFORM-2"],
    always: false, triggers: /webview/i, tools: ["Burp Suite", "test page you control"],
    steps: [
      "Find every route that loads a URL in a WebView.",
      "Point it at a test page you control and check JavaScript bridges, file:// access and navigation outside the allow-list."
    ],
    pass: "Only allow-listed origins load, no sensitive bridge is reachable from untrusted content."
  },
  {
    id: "MT-11", title: "Log leakage in the release build", masvs: ["MASVS-STORAGE-2"],
    always: false, triggers: /log/i, tools: ["adb logcat", "Console.app / idevicesyslog"],
    steps: [
      "Run the release build while tailing device logs.",
      "Exercise login, OTP, payments and error paths.",
      "Search the output for tokens, passwords, OTPs, headers and response bodies."
    ],
    pass: "No credentials, PII or full API payloads appear in logs."
  },
  {
    id: "MT-12", title: "Backup exposure", masvs: ["MASVS-STORAGE-2"],
    always: false, triggers: /backup/i, tools: ["adb", "iOS backup"],
    steps: [
      "Review backup rules and manifest flags.",
      "Run a backup/restore cycle on a test device and check which app files are included."
    ],
    pass: "Sensitive files are excluded from backups."
  },
  {
    id: "MT-13", title: "Analytics and crash-report payloads", masvs: ["MASVS-PRIVACY-1"],
    always: false, triggers: /analytics|crash reporting/i, tools: ["Burp Suite"],
    steps: [
      "Capture traffic to analytics and crash-reporting endpoints during normal use and after a forced crash.",
      "Inspect events, custom keys and user identifiers for PII, tokens or account numbers."
    ],
    pass: "No credentials or unnecessary personal data are sent to third parties."
  },
  {
    id: "MT-14", title: "Release build hardening", masvs: ["MASVS-RESILIENCE-3", "MASVS-RESILIENCE-4"],
    always: false, triggers: /obfuscat|minif|shrink|split debug|debuggable/i, tools: ["jadx", "apktool", "strings"],
    steps: [
      "Decompile the release APK; confirm Java/Kotlin names are minified and the debuggable flag is off.",
      "Check that Flutter symbols are split out and archived, and that libapp.so holds no secrets or internal URLs."
    ],
    pass: "Release artefacts are obfuscated, not debuggable, and contain no embedded secrets."
  },
  {
    id: "MT-15", title: "Dependency exploitability review", masvs: ["MASVS-CODE-3"],
    always: false, triggers: /dependency/i, tools: ["Advisory text", "code search"],
    steps: [
      "For each vulnerable package, read the advisory and find where the app calls the affected API.",
      "Record the outcome with triage_finding: confirmed, false_positive (not reachable) or accepted_risk with an expiry."
    ],
    pass: "Every high/critical dependency finding has a recorded decision or an upgrade."
  }
];

function buildManualPlan(report, { platform = "both" } = {}) {
  const tests = [];
  for (const test of MANUAL_TESTS) {
    const related = report.findings.filter(f => test.triggers.test(f.title));
    if (!test.always && related.length === 0) continue;
    tests.push({
      id: test.id,
      title: test.title,
      masvs: test.masvs,
      tools: test.tools,
      steps: test.steps,
      passCriteria: test.pass,
      why: related.length ? "Static scan produced related findings" : "Standard check: static scanning cannot verify this",
      relatedFindings: related.slice(0, 10).map(f => ({ fingerprint: f.fingerprint, severity: f.severity, title: f.title, file: f.file }))
    });
  }
  return {
    generatedAt: new Date().toISOString(),
    platform,
    note: "Run only against builds and backends you are authorised to test, using test accounts. Record results with triage_finding.",
    totalTests: tests.length,
    tests
  };
}

/* ------------------------------------------------------------------ */
/* Markdown renderers (Azure DevOps build summary / PR evidence)       */
/* ------------------------------------------------------------------ */

function renderManualPlanMarkdown(plan) {
  const lines = [`# Manual security test plan`, ``, plan.note, ``];
  for (const t of plan.tests) {
    lines.push(`## ${t.id} ${t.title}`, `MASVS: ${t.masvs.join(", ")}  `, `Tools: ${t.tools.join(", ")}  `, `Why: ${t.why}`, ``);
    t.steps.forEach((s, i) => lines.push(`${i + 1}. ${s}`));
    lines.push(``, `Pass criteria: ${t.passCriteria}`);
    if (t.relatedFindings.length) {
      lines.push(``, `Related findings:`);
      for (const f of t.relatedFindings) lines.push(`- \`${f.fingerprint}\` ${f.severity} ${f.title} (${f.file ?? "n/a"})`);
    }
    lines.push(``, `Result: [ ] Pass  [ ] Fail  [ ] N/A   Tester: ________   Evidence: ________`, ``);
  }
  return lines.join("\n");
}

function renderSummaryMarkdown(report, gate, comparison) {
  const s = report.severitySummary;
  const lines = [
    `# VAPT security gate: ${gate.decision}`,
    ``,
    `Findings: ${report.totalFindings} (Critical ${s.CRITICAL}, High ${s.HIGH}, Medium ${s.MEDIUM}, Low ${s.LOW}, Unknown ${s.UNKNOWN})`,
    `Blocking: ${gate.counts.blocking} | Warnings: ${gate.counts.warnings} | Waived: ${gate.counts.waived}`,
    `Policy: ${gate.policy.source}`,
    ``
  ];
  if (gate.scanErrors.length) {
    lines.push(`## Scanner errors`, ...gate.scanErrors.map(e => `- ${e.scanType}: ${e.error}`), ``);
  }
  if (gate.blocking.length) {
    lines.push(`## Blocking findings`, `| Severity | Finding | Location | MASVS | Fingerprint | Why |`, `|---|---|---|---|---|---|`);
    for (const f of gate.blocking) {
      lines.push(`| ${f.severity} | ${f.title} | ${f.file ?? ""}${f.line ? `:${f.line}` : ""} | ${f.masvsControls.join(", ")} | \`${f.fingerprint}\` | ${f.reason} |`);
    }
    lines.push(``);
  }
  if (comparison) {
    const c = comparison.summary;
    lines.push(`## Compared with baseline`, `Fixed: ${c.fixed} | Newly introduced: ${c.introduced} | Unchanged: ${c.unchanged} | Severity changed: ${c.severityChanged}`, ``);
    for (const f of comparison.introduced.filter(x => sevRank(x.severity) >= sevRank("MEDIUM")).slice(0, 25)) {
      lines.push(`- NEW ${f.severity}: ${f.title} (${f.file ?? ""})`);
    }
    for (const f of comparison.fixed.slice(0, 25)) lines.push(`- FIXED ${f.severity}: ${f.title} (${f.file ?? ""})`);
    for (const caveat of comparison.caveats) lines.push(`- Caveat: ${caveat}`);
    lines.push(``);
  }
  if (gate.notes.length) lines.push(`## Notes`, ...gate.notes.map(n => `- ${n}`), ``);
  if (report.falsePositives?.length) {
    lines.push(`## Known false positives (excluded)`, `Reference: ${FLUTTER_FP_REFERENCE}`, ``);
    for (const f of report.falsePositives) lines.push(`- ${f.severity} ${f.title} (${f.file ?? "n/a"}): ${f.falsePositive.reason}`);
    lines.push(``);
  }
  lines.push(`## MASVS coverage`, `| Control | Automated indicators | Findings | Manual tests |`, `|---|---|---|---|`);
  for (const m of report.masvsCoverage) {
    lines.push(`| ${m.control} | ${m.automatedIndicators ? "yes (indicators only)" : "none"} | ${m.findings} | ${m.manualTests.join(", ") || "-"} |`);
  }
  return lines.join("\n");
}

/* ================================================================== */
/* GOVERNANCE TOOLS + CI/CD CLI                                        */
/* ================================================================== */

const REPORT_DEFAULT = path.join(VAPT_DIR, "reports", "latest.json");
const BASELINE_DEFAULT = path.join(VAPT_DIR, "baseline.json");

// MCP tools may only touch files inside the project. The CLI is run by the
// pipeline owner, so it may write reports to the agent's staging directory.
function resolveInside(root, candidate, fallback) {
  const target = path.resolve(root, candidate ?? fallback);
  const rel = path.relative(root, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error("Path must be inside the project directory.");
  }
  return target;
}

async function readJson(file, label) {
  try {
    return JSON.parse(await readFile(file, "utf8"));
  } catch (error) {
    if (error.code === "ENOENT") throw new Error(`${label} not found at ${file}. Run run_all_scans first.`);
    throw new Error(`${label} is not valid JSON: ${error.message}`);
  }
}

async function writeJson(file, data) {
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, JSON.stringify(data, null, 2));
}

async function scanProject(root, deps, options = {}) {
  const results = await deps.runAllScans(root, options);
  const pubspec = await readFile(path.join(root, "pubspec.yaml"), "utf8").catch(() => "");
  return consolidate(root, results, pubspec);
}

async function gateProject(root, report, { baselineFile, failOnNew } = {}) {
  const policy = await loadPolicy(root);
  if (failOnNew) policy.failOnNew = true;
  const triage = await loadTriage(root);
  const triaged = applyTriage(report.findings, triage);

  let comparison = null;
  const extraNotes = [];
  try {
    const baseline = await readJson(baselineFile ?? path.join(root, BASELINE_DEFAULT), "Baseline");
    comparison = compareReports(baseline, report);
  } catch (error) {
    if (policy.failOnNew) extraNotes.push(`failOnNew is enabled but no usable baseline was found (${error.message})`);
  }

  const gate = evaluateGate(report, triaged, policy, comparison);
  gate.notes.push(...extraNotes);
  return { gate, comparison, triaged };
}

function slim(report) {
  const { findings, masvsCoverage, ...rest } = report;
  return rest;
}

function registerGovernanceTools(server, deps) {
  const { validateProjectPath, textResponse, errorResponse } = deps;
  const wrap = handler => async args => {
    try { return await handler(args); } catch (error) { return errorResponse(error); }
  };

  server.registerTool("run_all_scans", {
    description: "Run every scanner server-side, add stable fingerprints and MASVS control mapping, and save the full report to .vapt/reports/latest.json. Returns a summary only.",
    inputSchema: { projectPath: z.string().min(1) }
  }, wrap(async ({ projectPath }) => {
    const root = await validateProjectPath(projectPath);
    const report = await scanProject(root, deps);
    const file = resolveInside(root, REPORT_DEFAULT);
    await writeJson(file, report);
    const reportPdf = await writePdfReport(root, report, path.dirname(file));
    return textResponse({
      ...slim(report),
      reportPath: file,
      reportPdf,
      topFindings: report.findings.slice(0, 15).map(f => ({
        fingerprint: f.fingerprint, severity: f.severity, title: f.title, file: f.file, line: f.line, masvs: f.owaspControl
      }))
    });
  }));

  server.registerTool("evaluate_security_gate", {
    description: "Apply the agreed policy (.vapt/policy.yaml) and developer triage (.vapt/triage.yaml) to the latest report and return PASS or FAIL with the blocking findings.",
    inputSchema: {
      projectPath: z.string().min(1),
      reportPath: z.string().optional(),
      baselinePath: z.string().optional(),
      failOnNew: z.boolean().optional()
    }
  }, wrap(async ({ projectPath, reportPath, baselinePath, failOnNew }) => {
    const root = await validateProjectPath(projectPath);
    const report = await readJson(resolveInside(root, reportPath, REPORT_DEFAULT), "Report");
    const { gate } = await gateProject(root, report, {
      baselineFile: baselinePath ? resolveInside(root, baselinePath) : undefined,
      failOnNew
    });
    return textResponse(gate);
  }));

  server.registerTool("save_baseline", {
    description: "Save the latest report as the baseline that future scans are compared against (.vapt/baseline.json). Commit it to the repository.",
    inputSchema: { projectPath: z.string().min(1), reportPath: z.string().optional() }
  }, wrap(async ({ projectPath, reportPath }) => {
    const root = await validateProjectPath(projectPath);
    const report = await readJson(resolveInside(root, reportPath, REPORT_DEFAULT), "Report");
    const target = resolveInside(root, BASELINE_DEFAULT);
    await writeJson(target, report);
    return textResponse({ status: "SAVED", baselinePath: target, totalFindings: report.totalFindings });
  }));

  server.registerTool("compare_scans", {
    description: "Compare the latest report with the baseline: which findings are fixed, which are newly introduced, which changed severity.",
    inputSchema: {
      projectPath: z.string().min(1),
      baselinePath: z.string().optional(),
      currentPath: z.string().optional()
    }
  }, wrap(async ({ projectPath, baselinePath, currentPath }) => {
    const root = await validateProjectPath(projectPath);
    const baseline = await readJson(resolveInside(root, baselinePath, BASELINE_DEFAULT), "Baseline");
    const current = await readJson(resolveInside(root, currentPath, REPORT_DEFAULT), "Current report");
    return textResponse(compareReports(baseline, current));
  }));

  server.registerTool("list_findings", {
    description: "List findings from the latest report with their fingerprints, MASVS controls and triage status, so they can be reviewed and triaged.",
    inputSchema: {
      projectPath: z.string().min(1),
      minSeverity: z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]).default("MEDIUM"),
      triageStatus: z.enum(["untriaged", "confirmed", "false_positive", "accepted_risk"]).optional(),
      limit: z.number().int().min(1).max(200).default(50)
    }
  }, wrap(async ({ projectPath, minSeverity, triageStatus, limit }) => {
    const root = await validateProjectPath(projectPath);
    const report = await readJson(resolveInside(root, undefined, REPORT_DEFAULT), "Report");
    const triaged = applyTriage(report.findings, await loadTriage(root));
    const rows = triaged.findings
      .filter(f => sevRank(f.severity) >= sevRank(minSeverity))
      .filter(f => !triageStatus || f.triageStatus === triageStatus);
    return textResponse({
      total: rows.length,
      shown: Math.min(rows.length, limit),
      findings: rows.slice(0, limit).map(f => ({
        fingerprint: f.fingerprint, severity: f.severity, confidence: f.confidence, title: f.title,
        file: f.file, line: f.line, masvs: f.masvsControls, triageStatus: f.triageStatus,
        recommendation: f.recommendation
      })),
      staleTriage: triaged.staleTriage,
      expiredAcceptances: triaged.expiredAcceptances
    });
  }));

  server.registerTool("triage_finding", {
    description: "Record a developer decision for a finding in .vapt/triage.yaml: confirmed, false_positive or accepted_risk. A reason and reviewer are required; accepted_risk also needs an expiry date. Commit the file so the decision is peer-reviewed.",
    inputSchema: {
      projectPath: z.string().min(1),
      fingerprint: z.string().min(8),
      status: z.enum(["confirmed", "false_positive", "accepted_risk"]),
      reason: z.string().min(10),
      reviewer: z.string().min(1),
      expiresAt: z.string().optional(),
      ticket: z.string().optional()
    }
  }, wrap(async ({ projectPath, fingerprint, status, reason, reviewer, expiresAt, ticket }) => {
    const root = await validateProjectPath(projectPath);
    const report = await readJson(resolveInside(root, undefined, REPORT_DEFAULT), "Report");
    const finding = report.findings.find(f => f.fingerprint === fingerprint);
    if (!finding) throw new Error(`No finding with fingerprint ${fingerprint} in the latest report. Use list_findings to get valid fingerprints.`);
    const policy = await loadPolicy(root);
    const record = await setTriage(root, {
      fingerprint, status, reason, reviewer, expiresAt, ticket, title: finding.title, file: finding.file
    }, policy);
    return textResponse({ status: "RECORDED", fingerprint, record, file: `${VAPT_DIR}/triage.yaml` });
  }));

  server.registerTool("generate_manual_test_plan", {
    description: "Generate manual runtime test cases (pinning bypass, storage dumps, token replay, IDOR, OTP abuse, deep links and more) for what static scanning cannot verify, tied to the latest findings and MASVS controls.",
    inputSchema: {
      projectPath: z.string().min(1),
      platform: z.enum(["android", "ios", "both"]).default("both"),
      format: z.enum(["json", "markdown"]).default("markdown")
    }
  }, wrap(async ({ projectPath, platform, format }) => {
    const root = await validateProjectPath(projectPath);
    const report = await readJson(resolveInside(root, undefined, REPORT_DEFAULT), "Report");
    const plan = buildManualPlan(report, { platform });
    if (format === "json") return textResponse(plan);
    return { content: [{ type: "text", text: renderManualPlanMarkdown(plan) }] };
  }));
}

/* ------------------------------------------------------------------ */
/* CLI for CI: node index.js --cli <command> [options]                 */
/* ------------------------------------------------------------------ */

function azureIssue(type, finding) {
  const location = finding.file ? `;sourcepath=${finding.file}${finding.line ? `;linenumber=${finding.line}` : ""}` : "";
  const message = `[${finding.severity}] ${finding.title} (${finding.masvsControls.join(", ")}) fingerprint=${finding.fingerprint}`;
  console.log(`##vso[task.logissue type=${type}${location}]${message}`);
}

async function runCli(argv, deps) {
  const { positionals, values } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      project: { type: "string", default: "." },
      out: { type: "string" },
      baseline: { type: "string" },
      "fail-on-new": { type: "boolean", default: false },
      "no-progress": { type: "boolean", default: false }
    }
  });
  const command = positionals[0] ?? "gate";
  const root = await deps.validateProjectPath(values.project);
  const outDir = values.out ? path.resolve(values.out) : path.join(root, "vapt-report");
  const baselineFile = values.baseline ? path.resolve(root, values.baseline) : undefined;

  if (!["gate", "scan", "baseline"].includes(command)) {
    throw new Error(`Unknown command '${command}'. Use: gate | scan | baseline`);
  }

  const showProgress = command === "scan" && !values["no-progress"];
  const onProgress = showProgress
    ? ({ completed, total, stage }) => {
        console.error(`Scanning: ${Math.floor(completed / total * 100)}% - ${stage}`);
      }
    : undefined;
  const report = await scanProject(root, deps, { onProgress });
  await writeJson(path.join(outDir, "latest.json"), report);
  // Also keep a copy in the project so triage_finding and the MCP tools see the same data.
  await writeJson(path.join(root, REPORT_DEFAULT), report);

  if (command === "scan") {
    if (showProgress) console.error("Generating PDF report...");
    const pdfFile = await writePdfReport(root, report, outDir);
    if (showProgress) console.error("Reports saved.");
    console.log(JSON.stringify(slim(report), null, 2));
    console.log(`PDF report: ${pdfFile}`);
    return;
  }

  if (command === "baseline") {
    await writeJson(path.join(root, BASELINE_DEFAULT), report);
    console.log(`Baseline saved to ${path.join(root, BASELINE_DEFAULT)} (${report.totalFindings} findings). Commit it.`);
    return;
  }

  const { gate, comparison } = await gateProject(root, report, {
    baselineFile,
    failOnNew: values["fail-on-new"]
  });

  const summaryFile = path.join(outDir, "summary.md");
  await mkdir(outDir, { recursive: true });
  await writeFile(summaryFile, renderSummaryMarkdown(report, gate, comparison));
  await writeFile(path.join(outDir, "manual-test-plan.md"), renderManualPlanMarkdown(buildManualPlan(report)));
  await writeJson(path.join(outDir, "gate.json"), gate);
  console.log(`PDF report: ${await writePdfReport(root, report, outDir, gate)}`);
  if (comparison) await writeJson(path.join(outDir, "comparison.json"), comparison);

  for (const finding of gate.blocking) azureIssue("error", finding);
  for (const finding of gate.warnings.slice(0, 50)) azureIssue("warning", finding);
  for (const error of gate.scanErrors) console.log(`##vso[task.logissue type=error]Scanner failed: ${error.scanType}: ${error.error}`);
  console.log(`##vso[task.uploadsummary]${summaryFile}`);
  console.log(`##vso[task.setvariable variable=VaptGateDecision]${gate.decision}`);
  console.log(`VAPT gate: ${gate.decision} (blocking ${gate.counts.blocking}, warnings ${gate.counts.warnings}, waived ${gate.counts.waived})`);

  process.exitCode = gate.exitCode;
}


export { dependencyResultToScan, registerGovernanceTools, runCli };
