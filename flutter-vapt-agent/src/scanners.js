import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { readFile, readdir, stat } from "node:fs/promises";
import path from "node:path";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { calculateBaseScore } from "cvss4";
import { dependencyResultToScan } from "./governance.js";
import { shortHash, toPosix } from "./utils.js";

const execFileAsync = promisify(execFile);
const APP_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const DART_ANALYZER_DIR = path.join(APP_ROOT, "tools", "dart_analyzer");

const server = new McpServer({
  name: "flutter-vapt-agent",
  version: "1.2.0"
});

const IGNORED_DIRS = new Set([
  ".git", "node_modules", "build", ".dart_tool", "Pods",
  "DerivedData", ".gradle", ".idea", ".vscode", "coverage"
]);
// Flutter test folders at the project root only: tests are not shipped and mostly produce fake-secret/localhost noise.
const IGNORED_ROOT_DIRS = new Set(["test", "integration_test"]);
const MAX_FILE_SIZE = 1024 * 1024;
const MAX_ARTIFACT_SIZE = 500 * 1024 * 1024;

// Registry of file scanners, filled by registerFileScanTool and used by run_all_scans and the CLI.
const SCANNERS = new Map();

const MANUAL_SECURITY_CHECKLIST = [
  { id: "MANUAL-01", test: "Certificate pinning bypass using an authorized runtime instrumentation test", masvsCategory: "NETWORK", type: "Manual runtime test" },
  { id: "MANUAL-02", test: "Root and jailbreak detection bypass resistance", masvsCategory: "RESILIENCE", type: "Manual device test" },
  { id: "MANUAL-03", test: "Sensitive storage inspection and dumps on a real device", masvsCategory: "STORAGE", type: "Manual device test" },
  { id: "MANUAL-04", test: "Verify previously issued tokens are rejected after logout", masvsCategory: "AUTH", type: "Manual API test" },
  { id: "MANUAL-05", test: "Cross-user data authorization testing with approved test accounts", masvsCategory: "AUTH", type: "Manual backend test" },
  { id: "MANUAL-06", test: "NFC and biometric behavior on supported physical hardware", masvsCategory: "PLATFORM", type: "Manual hardware test" }
];

function classifySeverity(score) {
  if (score === null || !Number.isFinite(score)) return "UNKNOWN";
  if (score === 0) return "NONE";
  if (score < 4) return "LOW";
  if (score < 7) return "MEDIUM";
  if (score < 9) return "HIGH";
  return "CRITICAL";
}

function getSeverity(advisory) {
  for (const entry of advisory.severity ?? []) {
    if (typeof entry.score === "string" && entry.score.startsWith("CVSS:")) {
      try {
        const score = calculateBaseScore(entry.score);
        return {
          severity: classifySeverity(score),
          cvssScore: score,
          cvssVector: entry.score,
          severitySource: entry.type ?? "OSV CVSS"
        };
      } catch {
        // Try another available severity source.
      }
    }
  }

  const label =
    advisory.database_specific?.severity ??
    advisory.affected?.find(item => item.database_specific?.severity)
      ?.database_specific?.severity;

  if (typeof label === "string") {
    const mapped = {
      CRITICAL: "CRITICAL",
      HIGH: "HIGH",
      MEDIUM: "MEDIUM",
      MODERATE: "MEDIUM",
      LOW: "LOW"
    };
    const severity = mapped[label.toUpperCase()];
    if (severity) {
      return {
        severity,
        cvssScore: null,
        cvssVector: null,
        severitySource: "OSV database severity label"
      };
    }
  }

  return {
    severity: "UNKNOWN",
    cvssScore: null,
    cvssVector: null,
    severitySource: "Severity not provided or unsupported"
  };
}

function getFixedVersions(advisory, packageName) {
  const affected = (advisory.affected ?? []).filter(
    item => item.package?.name === packageName &&
      item.package?.ecosystem === "Pub"
  );
  return [...new Set(affected.flatMap(item =>
    (item.ranges ?? []).flatMap(range =>
      (range.events ?? []).filter(event => event.fixed).map(event => event.fixed)
    )
  ))];
}

async function validateProjectPath(projectPath) {
  const root = path.resolve(projectPath);
  const details = await stat(root);
  if (!details.isDirectory()) {
    throw new Error("Provided project path is not a directory.");
  }
  return root;
}

async function collectFiles(root, extensions) {
  const files = [];

  async function walk(directory) {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        const skipRootDir = directory === root && IGNORED_ROOT_DIRS.has(entry.name);
        if (!IGNORED_DIRS.has(entry.name) && !skipRootDir) await walk(fullPath);
      } else if (
        entry.isFile() &&
        extensions.includes(path.extname(entry.name).toLowerCase())
      ) {
        files.push(fullPath);
      }
    }
  }

  await walk(root);
  return files;
}

// Blanks out comments (keeps every other character offset and all newlines, so line numbers stay correct).
// String literals are respected, so "https://..." is never mistaken for a comment.
const C_STYLE_EXTENSIONS = new Set([".dart", ".kt", ".java", ".swift", ".gradle", ".kts"]);
const XML_STYLE_EXTENSIONS = new Set([".xml", ".plist"]);

function blank(text) {
  return text.replace(/[^\r\n]/g, " ");
}

function stripCStyleComments(src, maskStrings = false) {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === "/" && next === "/") {
      let end = src.indexOf("\n", i);
      if (end === -1) end = n;
      out += blank(src.slice(i, end));
      i = end;
    } else if (ch === "/" && next === "*") {
      // Dart, Kotlin and Swift allow nested block comments.
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (src[j] === "/" && src[j + 1] === "*") { depth++; j += 2; }
        else if (src[j] === "*" && src[j + 1] === "/") { depth--; j += 2; }
        else j++;
      }
      out += blank(src.slice(i, j));
      i = j;
    } else if (ch === "'" || ch === "\"") {
      const triple = src.startsWith(ch.repeat(3), i);
      const quote = triple ? ch.repeat(3) : ch;
      const raw = i > 0 && src[i - 1] === "r";
      let j = i + quote.length;
      while (j < n) {
        if (!raw && src[j] === "\\") { j += 2; continue; }
        if (src.startsWith(quote, j)) { j += quote.length; break; }
        if (!triple && src[j] === "\n") break; // unterminated single-line string
        j++;
      }
      out += maskStrings ? blank(src.slice(i, j)) : src.slice(i, j);
      i = j;
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

function stripXmlComments(src) {
  return src.replace(/<!--[\s\S]*?-->/g, match => blank(match));
}

function stripComments(content, extension) {
  if (C_STYLE_EXTENSIONS.has(extension)) return stripCStyleComments(content);
  if (XML_STYLE_EXTENSIONS.has(extension)) return stripXmlComments(content);
  return content;
}

async function readProjectFiles(root, extensions) {
  const filePaths = await collectFiles(root, extensions);
  const files = [];
  const skippedFiles = [];

  for (const file of filePaths) {
    try {
      const details = await stat(file);
      if (details.size > MAX_FILE_SIZE) {
        skippedFiles.push({
          file: toPosix(path.relative(root, file)),
          reason: "File exceeds 1 MB limit"
        });
        continue;
      }
      const raw = await readFile(file, "utf8");
      files.push({
        file: toPosix(path.relative(root, file)),
        // Scanners see code with comments blanked out; "raw" keeps the original text.
        content: stripComments(raw, path.extname(file).toLowerCase()),
        raw
      });
    } catch {
      skippedFiles.push({
        file: toPosix(path.relative(root, file)),
        reason: "File could not be read"
      });
    }
  }
  await annotateDartSourceMetadata(files);
  return { files, skippedFiles };
}

async function annotateDartSourceMetadata(files) {
  const dartFiles = files.filter(file => path.extname(file.file).toLowerCase() === ".dart");
  if (!dartFiles.length) return;

  const input = JSON.stringify(dartFiles.map(file => ({
    file: file.file,
    source: file.raw ?? file.content
  })));
  if (Buffer.byteLength(input, "utf8") > 64 * 1024 * 1024) {
    throw new Error("Dart AST input exceeds 64 MB; reduce the project scan scope.");
  }

  const command = process.platform === "win32" ? (process.env.ComSpec ?? "cmd.exe") : "dart";
  const args = process.platform === "win32"
    ? ["/d", "/s", "/c", "dart run bin/analyze_storage_keys.dart"]
    : ["run", "bin/analyze_storage_keys.dart"];
  const child = spawn(command, args, {
    cwd: DART_ANALYZER_DIR,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"]
  });
  let stdout = "";
  let stderr = "";
  const outputLimit = 8 * 1024 * 1024;
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", chunk => {
    stdout += chunk;
    if (Buffer.byteLength(stdout, "utf8") > outputLimit) child.kill();
  });
  child.stderr.on("data", chunk => { stderr = (stderr + chunk).slice(-8192); });

  const exitCode = await new Promise((resolve, reject) => {
    child.once("error", reject);
    child.stdin.once("error", reject);
    child.once("close", (code, signal) => {
      if (signal) reject(new Error(`Dart AST analyzer stopped by signal ${signal}.`));
      else resolve(code);
    });
    child.stdin.end(input);
  }).catch(error => {
    if (error.code === "ENOENT") {
      throw new Error("Dart SDK is required for Dart AST analysis. Install Flutter/Dart, then run `dart pub get` in flutter-vapt-agent/tools/dart_analyzer.");
    }
    throw error;
  });

  if (exitCode !== 0) {
    throw new Error(`Dart AST analysis failed. Run \`dart pub get\` in flutter-vapt-agent/tools/dart_analyzer. ${stderr.trim()}`);
  }

  let annotations;
  try {
    annotations = JSON.parse(stdout);
  } catch (error) {
    throw new Error(`Dart AST analyzer returned invalid output: ${error.message}`);
  }
  for (const file of dartFiles) {
    const fileAnnotations = annotations[file.file] ?? {};
    file.secureStorageKeyLabelLines =
      fileAnnotations.secureStorageKeyLabelLines ?? [];
    file.sqliteOpenCalls = fileAnnotations.sqliteOpenCalls ?? [];
    file.debugLogOffsets = fileAnnotations.debugLogOffsets ?? [];
    file.deviceIntegrityChecks = fileAnnotations.deviceIntegrityChecks ?? [];
  }
}

function makeFinding({
  id,
  title,
  severity,
  file,
  line,
  evidence,
  recommendation,
  confidence = "MEDIUM",
  masvsCategory = "CODE",
  owaspControl = null,
  matchKey = null
}) {
  return {
    id, title, severity, file, line, evidence, recommendation,
    confidence, masvsCategory, owaspControl, matchKey
  };
}

function buildScanReport(scanType, findings, limitations = []) {
  const severitySummary = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0
  };
  for (const finding of findings) {
    if (Object.hasOwn(severitySummary, finding.severity)) {
      severitySummary[finding.severity]++;
    }
  }
  return {
    scanType,
    status: "COMPLETED",
    totalFindings: findings.length,
    severitySummary,
    findings,
    limitations
  };
}

function getLineNumber(content, index) {
  return content.slice(0, index).split("\n").length;
}

function textResponse(data) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }]
  };
}

function errorResponse(error) {
  return {
    isError: true,
    content: [{
      type: "text",
      text: `Security scan failed: ${error?.message ?? String(error)}`
    }]
  };
}

function registerFileScanTool(
  toolName,
  description,
  extensions,
  scanFunction,
  limitations = []
) {
  SCANNERS.set(toolName, { extensions, scanFunction, limitations });
  server.registerTool(
    toolName,
    {
      description,
      inputSchema: { projectPath: z.string().min(1) }
    },
    async ({ projectPath }) => {
      try {
        const root = await validateProjectPath(projectPath);
        const { files, skippedFiles } =
          await readProjectFiles(root, extensions);
        const findings = scanFunction(files, root);
        const report = buildScanReport(toolName, findings, limitations);
        report.projectPath = root;
        report.filesScanned = files.length;
        report.skippedFiles = skippedFiles;
        return textResponse(report);
      } catch (error) {
        return errorResponse(error);
      }
    }
  );
}

function findingsFromChecks(files, checks, prefix, category, confidence = "MEDIUM") {
  const findings = [];
  for (const file of files) {
    for (const check of checks) {
      for (const match of file.content.matchAll(check.regex)) {
        if (check.skipIf?.(match[0], file, match.index)) continue;
        findings.push(makeFinding({
          id: `${prefix}-${findings.length + 1}`,
          title: check.title,
          severity: check.severity ?? "MEDIUM",
          file: file.file,
          line: getLineNumber(file.content, match.index),
          evidence: check.evidence ?? "[Potential security-related code pattern]",
          recommendation: check.recommendation,
          confidence: check.confidence ?? confidence,
          masvsCategory: check.masvsCategory ?? category,
          matchKey: shortHash(match[0])
        }));
      }
    }
  }
  return findings;
}

// TOOL 1: MCP CONNECTION TEST
server.registerTool(
  "hello_vapt",
  {
    description: "Check whether the Flutter VAPT MCP server is connected.",
    inputSchema: { name: z.string().default("Developer") }
  },
  async ({ name }) => ({
    content: [{
      type: "text",
      text: `Hello ${name}! Flutter VAPT MCP Server is connected successfully.`
    }]
  })
);

// TOOL 2: DEPENDENCY VULNERABILITY SCANNER
// The scan logic lives in runDependencyScan so run_all_scans and the CLI can reuse it.
async function runDependencyScan(root) {
  const lockPath = path.join(root, "pubspec.lock");
  const lockData = YAML.parse(await readFile(lockPath, "utf8"));
  if (!lockData?.packages) {
    throw new Error("Invalid pubspec.lock: packages section not found.");
  }

  const allDependencies = Object.entries(lockData.packages);
  const dependencies = allDependencies
    .filter(([, details]) => details.source === "hosted")
    .map(([name, details]) => ({ name, version: String(details.version ?? "") }))
    .filter(pkg => pkg.version);

  const skippedDependencies = allDependencies
    .filter(([, details]) => details.source !== "hosted")
    .map(([name, details]) => ({ name, source: details.source ?? "Unknown" }));

  if (dependencies.length === 0) {
    return {
      scanType: "Flutter dependency vulnerability scan",
      status: "COMPLETED",
      projectPath: root,
      message: "No hosted dependencies with resolved versions were found.",
      skippedDependencies
    };
  }

  const response = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      queries: dependencies.map(pkg => ({
        package: { name: pkg.name, ecosystem: "Pub" },
        version: pkg.version
      }))
    }),
    signal: AbortSignal.timeout(30000)
  });

  if (!response.ok) {
    throw new Error(`OSV API returned HTTP ${response.status}`);
  }

  const osvData = await response.json();
  if (!Array.isArray(osvData.results)) {
    throw new Error("Unexpected response received from OSV.");
  }

  const ids = [...new Set(osvData.results.flatMap(
    result => (result.vulns ?? []).map(vuln => vuln.id)
  ))];

  const advisoryResults = await Promise.all(ids.map(async id => {
    try {
      const res = await fetch(
        `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
        { signal: AbortSignal.timeout(15000) }
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return { id, advisory: await res.json(), error: null };
    } catch (error) {
      return { id, advisory: null, error: error.message };
    }
  }));
  const advisoryMap = new Map(advisoryResults.map(item => [item.id, item]));

  const results = dependencies.map((pkg, index) => {
    const vulnIds = (osvData.results[index]?.vulns ?? []).map(v => v.id);
    const vulnerabilities = vulnIds.map(id => {
      const item = advisoryMap.get(id);
      if (!item?.advisory) {
        return {
          id,
          severity: "UNKNOWN",
          cvssScore: null,
          summary: "Advisory details could not be retrieved.",
          detailsError: item?.error ?? "Missing advisory details",
          fixedVersions: [],
          references: []
        };
      }
      const advisory = item.advisory;
      const severity = getSeverity(advisory);
      return {
        id: advisory.id,
        aliases: advisory.aliases ?? [],
        summary: advisory.summary ?? "No summary available",
        ...severity,
        masvsCategory: "CODE",
        fixedVersions: getFixedVersions(advisory, pkg.name),
        references: (advisory.references ?? []).map(ref => ref.url).filter(Boolean)
      };
    });
    return {
      package: pkg.name,
      version: pkg.version,
      status: vulnerabilities.length ? "VULNERABLE" : "NO_KNOWN_VULNERABILITY_FOUND",
      vulnerabilities
    };
  });

  const severitySummary = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0
  };
  for (const pkg of results) {
    for (const vuln of pkg.vulnerabilities) {
      if (Object.hasOwn(severitySummary, vuln.severity)) {
        severitySummary[vuln.severity]++;
      }
    }
  }

  return {
    scanType: "Flutter dependency vulnerability scan",
    status: "COMPLETED",
    projectPath: root,
    vulnerabilityDatabase: "OSV.dev",
    totalHostedDependenciesChecked: dependencies.length,
    vulnerablePackages: results.filter(p => p.status === "VULNERABLE").length,
    totalVulnerabilities: Object.values(severitySummary).reduce((a, b) => a + b, 0),
    severitySummary,
    results,
    skippedDependencies,
    limitations: [
      "Only known vulnerabilities recorded in OSV are checked.",
      "No matching advisory does not prove a package is secure.",
      "Unknown severity means severity information was unavailable or unsupported.",
      "SDK and non-hosted dependencies are not checked.",
      "This is not a complete mobile application penetration test."
    ]
  };
}

server.registerTool(
  "scan_dependencies",
  {
    description: "Scan resolved Flutter hosted dependencies against OSV.dev.",
    inputSchema: { projectPath: z.string().min(1) }
  },
  async ({ projectPath }) => {
    try {
      const root = await validateProjectPath(projectPath);
      return textResponse(await runDependencyScan(root));
    } catch (error) {
      return errorResponse(error);
    }
  }
);

// TOOL 3: HARDCODED SECRET SCANNER
registerFileScanTool(
  "scan_secrets",
  "Detect potential hardcoded API keys, passwords, tokens and private keys.",
  [".dart", ".json", ".yaml", ".yml", ".xml", ".gradle", ".kts", ".properties", ".plist", ".swift", ".kt", ".java", ".jks", ".keystore", ".pem", ".p12", ".key"],
  files => {
    const checks = [
      {
        regex: /\b(api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*["']([^"']{8,})["']/gi,
        title: "Potential hardcoded credential",
        severity: "HIGH",
        recommendation: "Remove hardcoded credentials and use an appropriate secret-management approach."
      },
      {
        regex: /\b(password|passwd)\b\s*[:=]\s*["']([^"']{4,})["']/gi,
        title: "Potential hardcoded password",
        severity: "HIGH",
        recommendation: "Remove hardcoded passwords and use a secure authentication flow."
      },
      {
        regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
        title: "Private key detected",
        severity: "CRITICAL",
        recommendation: "Remove the private key from source control and rotate it if it was exposed."
      }
    ];
    const findings = [];
    for (const file of files) {
      if (/\.(?:jks|keystore|pem|p12|key)$/i.test(file.file)) {
        findings.push(makeFinding({
          id: `SECRET-${findings.length + 1}`,
          title: "Potential private key or certificate bundled in project",
          severity: "HIGH",
          file: file.file,
          line: 1,
          evidence: "[Private key/certificate file name]",
          recommendation: "Keep signing credentials and private certificates outside the app source and source control.",
          masvsCategory: "CODE",
          owaspControl: "MASVS-CODE"
        }));
      }
    }
    for (const file of files) {
      for (const check of checks) {
        for (const match of (file.raw ?? file.content).matchAll(check.regex)) {
          const candidate = match[2] ?? match[0];
          if (/example|placeholder|dummy|your[_ -]?key|replace[_ -]?me|changeme/i.test(candidate)) continue;
          const line = getLineNumber(file.raw ?? file.content, match.index);
          const declaredName = match[1]?.toLowerCase().replace(/[^a-z0-9]/g, "");
          const declaredValue = candidate.toLowerCase().replace(/[^a-z0-9]/g, "");
          if (
            check.title === "Potential hardcoded credential" &&
            file.secureStorageKeyLabelLines?.includes(line) &&
            declaredName === declaredValue
          ) continue;
          findings.push(makeFinding({
            id: `SECRET-${findings.length + 1}`,
            title: check.title,
            severity: check.severity,
            file: file.file,
            line,
            evidence: "[REDACTED]",
            recommendation: check.recommendation,
            masvsCategory: "CODE",
            owaspControl: "MASVS-CODE"
          }));
        }
      }
    }
    return findings;
  },
  ["Regex-based detection may produce false positives; active status of credentials is not checked."]
);

// TOOL 4: ANDROID CONFIGURATION
registerFileScanTool(
  "scan_android_config",
  "Inspect Android manifest and Gradle files for common security risks.",
  [".xml", ".gradle", ".kts"],
  files => {
    const androidFiles = files.filter(f => f.file.split(/[\\/]/).includes("android"));
    return findingsFromChecks(androidFiles, [
      {
        regex: /android:usesCleartextTraffic\s*=\s*["']true["']/gi,
        title: "Android cleartext traffic enabled",
        severity: "HIGH",
        recommendation: "Disable cleartext traffic and use HTTPS."
      },
      {
        regex: /android:debuggable\s*=\s*["']true["']/gi,
        title: "Android debuggable enabled",
        severity: "HIGH",
        recommendation: "Ensure debuggable is disabled in release builds."
      },
      {
        regex: /<uses-permission\b[^>]*android:name\s*=\s*["']android\.permission\.(?:READ|WRITE)_EXTERNAL_STORAGE["'][^>]*>/gi,
        title: "App can read/write external storage",
        severity: "LOW",
        recommendation: "Validate any data read from external storage and never load executable code from it. Prefer scoped storage or the system picker."
      },
      {
        regex: /<uses-permission\b[^>]*android:name\s*=\s*["']android\.permission\.(?:READ_PHONE_STATE|SYSTEM_ALERT_WINDOW|RECORD_AUDIO|REQUEST_INSTALL_PACKAGES|ACCESS_BACKGROUND_LOCATION)["'][^>]*>/gi,
        title: "Potentially sensitive Android permission requires justification",
        severity: "LOW",
        recommendation: "Remove unused dangerous permissions and document the business need for each retained permission."
      },
      {
        regex: /(?:base-config|domain-config)\b[^>]*cleartextTrafficPermitted\s*=\s*["']true["']/gi,
        title: "Android network security config permits cleartext traffic",
        severity: "HIGH",
        recommendation: "Disable cleartext traffic in production network security configuration."
      },
      {
        regex: /android:allowBackup\s*=\s*["']true["']/gi,
        title: "Android backup enabled",
        severity: "MEDIUM",
        recommendation: "Review backup rules to prevent sensitive data exposure."
      },
      {
        // Matches the whole component element so the launcher activity can be recognised and skipped.
        regex: /<(activity-alias|activity|service|receiver|provider)\b[^>]*?android:exported\s*=\s*["']true["'][^>]*?(?:\/>|>[\s\S]*?<\/\1>)/gi,
        title: "Exported Android component requires review",
        severity: "LOW",
        // The launcher activity must be exported; skip it unless it also handles deep links (<data>).
        skipIf: m => /android\.intent\.action\.MAIN/.test(m) && /android\.intent\.category\.LAUNCHER/.test(m) && !/<data\b/.test(m),
        recommendation: "Review intent filters, permissions and access controls. Exported components are not automatically vulnerabilities."
      },
      {
        // allowBackup defaults to true when the attribute is absent. Skipped when backup rules are declared.
        regex: /<application\b(?![^>]*android:allowBackup)(?![^>]*android:(?:dataExtractionRules|fullBackupContent))[^>]*>/gi,
        title: "Android backup not explicitly disabled (allowBackup defaults to true)",
        severity: "MEDIUM",
        recommendation: 'Set android:allowBackup="false" on <application>, or declare android:dataExtractionRules / android:fullBackupContent that exclude sensitive data.'
      }
    ], "ANDROID", "PLATFORM");
  },
  ["Merged manifest and effective release build configuration are not verified."]
);

// TOOL 5: IOS CONFIGURATION
registerFileScanTool(
  "scan_ios_config",
  "Inspect iOS Info.plist and Xcode project settings for insecure ATS and release configuration.",
  [".plist", ".pbxproj"],
  files => {
    const iosFiles = files.filter(f => f.file.split(/[\\/]/).includes("ios"));
    return findingsFromChecks(iosFiles, [
      {
        regex: /<key>\s*NSAllowsArbitraryLoads\s*<\/key>\s*<true\s*\/>/gi,
        title: "iOS arbitrary network loads allowed",
        severity: "HIGH",
        recommendation: "Remove broad ATS exceptions and use secure HTTPS connections."
      },
      {
        regex: /<key>\s*NSExceptionAllowsInsecureHTTPLoads\s*<\/key>\s*<true\s*\/>/gi,
        title: "iOS insecure HTTP exception",
        severity: "HIGH",
        recommendation: "Remove unnecessary insecure HTTP exceptions."
      },
      {
        regex: /STRIP_INSTALLED_PRODUCT\s*=\s*NO|DEPLOYMENT_POSTPROCESSING\s*=\s*NO/gi,
        title: "iOS release binary stripping may be disabled",
        severity: "MEDIUM",
        recommendation: "Verify release build settings strip symbols and do not package debug symbols."
      }
    ], "IOS", "NETWORK");
  },
  ["Only XML-formatted plist files are inspected; binary plist files are not inspected."]
);

// TOOL 6: SECURE STORAGE
registerFileScanTool(
  "scan_secure_storage",
  "Identify potential insecure storage of sensitive values in Flutter Dart files.",
  [".dart"],
  files => findingsFromChecks(files, [
    {
      regex: /SharedPreferences[\s\S]{0,300}?(?:token|password|secret|auth)/gi,
      title: "Possible sensitive data in SharedPreferences",
      severity: "HIGH",
      recommendation: "Use platform-backed secure storage for sensitive credentials."
    },
    {
      regex: /(?:setString|setStringList)\s*\(\s*["'][^"']*(?:token|password|secret|auth)[^"']*["']/gi,
      title: "Potential sensitive value stored in preferences",
      severity: "HIGH",
      recommendation: "Review the preference key and use secure storage if it holds credentials."
    },
    {
      regex: /Hive[\s\S]{0,250}?(?:token|password|secret)/gi,
      title: "Possible sensitive data in Hive storage",
      severity: "MEDIUM",
      recommendation: "Assess database encryption and encryption-key management."
    },
    {
      regex: /GetStorage[\s\S]{0,250}?(?:token|password|secret|auth)/gi,
      title: "Possible sensitive data in GetStorage",
      severity: "MEDIUM",
      recommendation: "Do not store credentials in unencrypted key-value storage; use platform-backed secure storage."
    },
    {
      regex: /getExternalStorageDirectory|Directory\.downloads|\/(?:sdcard|storage\/emulated\/0)\/(?:Download|Documents)/gi,
      title: "Potential sensitive file stored in shared external storage",
      severity: "MEDIUM",
      recommendation: "Store sensitive files in the private application support directory and validate imported files."
    },
    {
      regex: /File\s*\([^)]*\)[\s\S]{0,200}?(?:token|password|secret)/gi,
      title: "Possible sensitive data in local file",
      severity: "HIGH",
      recommendation: "Avoid storing sensitive credentials in ordinary local files."
    }
  ], "STORAGE", "STORAGE", "LOW"),
  ["Static patterns cannot verify actual encryption or runtime storage behavior."]
);

// TOOL 6B: SQL INJECTION
registerFileScanTool(
  "scan_sql_queries",
  "Detect SQL statements built with Dart string interpolation instead of parameters.",
  [".dart"],
  files => findingsFromChecks(files, [
    {
      regex: /\b(?:rawQuery|rawInsert|rawUpdate|rawDelete|execute)\s*\(\s*(?:r)?["'][^"'`]*\$(?:\{?[A-Za-z_])/gi,
      title: "Potential SQL injection through interpolated query",
      severity: "HIGH",
      recommendation: "Use parameterized queries with placeholders and bound arguments; validate dynamic identifiers separately."
    }
  ], "SQL", "CODE"),
  ["Regex-based SQL detection is heuristic and may miss indirect query construction or identify non-SQL strings."]
);

// TOOL 7: NETWORK SECURITY
registerFileScanTool(
  "scan_network_security",
  "Inspect Dart source for insecure HTTP and TLS validation patterns.",
  [".dart"],
  files => findingsFromChecks(files, [
    {
      regex: /http:\/\/[^\s"'<>]+/gi,
      title: "Insecure HTTP URL",
      severity: "MEDIUM",
      evidence: "[HTTP URL redacted]",
      recommendation: "Use HTTPS for production network communication."
    },
    {
      regex: /badCertificateCallback\s*=[\s\S]{0,300}?=>\s*true/gi,
      title: "Potential TLS certificate validation bypass",
      severity: "CRITICAL",
      recommendation: "Remove certificate validation bypass and validate server certificates."
    },
    {
      regex: /validateCertificate\s*:\s*false/gi,
      title: "Certificate validation disabled",
      severity: "CRITICAL",
      recommendation: "Enable certificate validation."
    },
    {
      regex: /login\.partner\.microsoftonline\.cn/gi,
      title: "Microsoft authentication uses China-region authority",
      severity: "MEDIUM",
      recommendation: "Verify the Entra tenant authority and region; use the intended authority for this application."
    }
  ], "NETWORK", "NETWORK"),
  ["Static URL checks cannot establish actual TLS behavior; HTTP URLs may be development references."]
);

// TOOL 8: CRYPTOGRAPHY
registerFileScanTool(
  "scan_crypto_patterns",
  "Identify potentially weak cryptographic APIs and random-number usage.",
  [".dart"],
  files => findingsFromChecks(files, [
    {
      regex: /\bmd5\b/gi,
      title: "Potential MD5 usage",
      severity: "MEDIUM",
      recommendation: "Avoid MD5 for security-sensitive hashing."
    },
    {
      regex: /\bsha1\b/gi,
      title: "Potential SHA-1 usage",
      severity: "MEDIUM",
      recommendation: "Avoid SHA-1 for security-sensitive hashing."
    },
    {
      regex: /\bRandom\s*\(\s*\)/g,
      title: "Non-cryptographic random generator",
      severity: "MEDIUM",
      recommendation: "Use a cryptographically secure random source for security-sensitive values."
    },
    {
      regex: /AES\s*\/\s*ECB|AES\.ecb|AESMode\s*\.\s*ecb/gi,
      title: "Potential ECB encryption mode",
      severity: "HIGH",
      recommendation: "Use an appropriate authenticated encryption mode and safe key management."
    },
    {
      regex: /AES\s*\/\s*CBC|AES\.cbc|AESMode\s*\.\s*cbc|CBC[\s\S]{0,80}PKCS7|PKCS7[\s\S]{0,80}CBC/gi,
      title: "Potential unauthenticated AES-CBC encryption",
      severity: "MEDIUM",
      recommendation: "Prefer AES-GCM or another authenticated encryption mode; if CBC is required, authenticate ciphertext with a strong MAC."
    },
    {
      regex: /(?:\b(?:IV|iv|nonce)\s*[:=]\s*IV\.fromLength\s*\(\s*16\s*\)|\b(?:const|final)\s+(?:iv|nonce)\s*=\s*(?:\[[\d,\s]+\]|IV\s*\(\s*\[[\d,\s]+\]\)))/gi,
      title: "Potential static encryption IV or nonce",
      severity: "HIGH",
      recommendation: "Generate a unique unpredictable IV/nonce for each encryption operation and never reuse it with the same key."
    },
    {
      regex: /(?:Key\.fromUtf8|SecretKey)\s*\(\s*["'][^"']{16,}["']/gi,
      title: "Potential hardcoded cryptographic key",
      severity: "CRITICAL",
      evidence: "[REDACTED]",
      skipIf: m => /example|placeholder|dummy|replace[_ -]?me|changeme/i.test(m),
      recommendation: "Generate encryption keys securely and store them in platform-backed secure storage; never bundle literal keys."
    }
  ], "CRYPTO", "CRYPTO", "LOW"),
  [
    "Algorithm names alone do not establish insecure usage; review context and implementation.",
    "Hardcoded keys assigned to variables or passed indirectly may not be detected."
  ]
);

// TOOL 10: LOGGING
registerFileScanTool(
  "scan_logging",
  "Detect potential sensitive information exposed through print, debugPrint and log calls.",
  [".dart"],
  files => findingsFromChecks(files, [
    {
      regex: /\b(?:print|debugPrint|log)\s*\([^)]*\b(?:token|password|secret|authorization|accessToken|refreshToken)\b[^)]*\)/gi,
      title: "Potential sensitive information in application logs",
      severity: "HIGH",
      recommendation: "Remove sensitive values from logs and use safe, redacted logging.",
      masvsCategory: "PRIVACY",
      skipIf: (match, file, offset) =>
        file.debugLogOffsets?.includes(offset) &&
        /\b(?:token|accessToken|refreshToken)\b/i.test(match) &&
        !/\b(?:password|secret|authorization)\b/i.test(match)
    },
    {
      regex: /\b(?:print|debugPrint|log)\s*\([^)]*(?:response\.data|response\.body|request\.headers)[^)]*\)/gi,
      title: "Potential API response or request data logging",
      severity: "MEDIUM",
      recommendation: "Avoid logging complete API responses, headers or request bodies.",
      masvsCategory: "PRIVACY"
    },
    {
      regex: /\b(?:PrettyDioLogger|LogInterceptor)\s*\(/gi,
      title: "Dio logging interceptor requires release and redaction review",
      severity: "LOW",
      recommendation: "Ensure Dio logging interceptors are disabled in release builds and redact authorization headers and sensitive payloads."
    }
  ], "LOG", "PRIVACY", "LOW"),
  ["Regex-based checks may miss multiline or dynamically constructed logging statements."]
);

// TOOL 11: BUILD HARDENING
registerFileScanTool(
  "scan_build_hardening",
  "Inspect build scripts and Android Gradle configuration for release hardening.",
  [".yaml", ".yml", ".gradle", ".kts", ".properties"],
  files => {
    const findings = [];
    for (const file of files) {
      const isPipeline = /azure-pipelines|\.ya?ml$/i.test(file.file);
      const checks = isPipeline ? [
        {
          regex: /flutter\s+build\s+(?:apk|appbundle|ios)\b(?![^#\r\n]*--obfuscate)/gi,
          title: "Flutter release build command may omit obfuscation",
          severity: "MEDIUM",
          recommendation: "Review release build commands and enable --obfuscate where appropriate."
        },
        {
          regex: /flutter\s+build\s+(?:apk|appbundle|ios)\b(?![^#\r\n]*--split-debug-info)/gi,
          title: "Flutter release build command may omit split debug info",
          severity: "LOW",
          recommendation: "Configure --split-debug-info and securely archive symbol files."
        }
      ] : [
        {
          regex: /\bminifyEnabled\s+false\b/gi,
          title: "Android code minification disabled",
          severity: "MEDIUM",
          recommendation: "Review R8/ProGuard minification for release builds."
        },
        {
          regex: /\bshrinkResources\s+false\b/gi,
          title: "Android resource shrinking disabled",
          severity: "LOW",
          recommendation: "Consider enabling resource shrinking in release builds."
        },
        {
          regex: /\bdebuggable\s*=\s*true\b/gi,
          title: "Debuggable configuration enabled",
          severity: "HIGH",
          recommendation: "Ensure release variants are not debuggable."
        },
        {
          regex: /\bminSdk(?:Version)?\s*(?:=|\s)\s*(?:1\d|2[0-3])\b/gi,
          title: "Android minimum SDK is below the security baseline",
          severity: "MEDIUM",
          recommendation: "Review compatibility requirements and target API 24 or higher where supported."
        }
      ];
      findings.push(...findingsFromChecks([file], checks, "BUILD", "CODE"));
    }
    return findings;
  },
  ["Static checks cannot establish the effective release variant or inspect externally referenced pipeline templates."]
);

// TOOL 12: DEEP LINKS AND WEBVIEW
registerFileScanTool(
  "scan_deeplinks_webview",
  "Inspect deep-link handlers, Android intent filters and WebView security configuration.",
  [".dart", ".xml", ".kt", ".java"],
  files => findingsFromChecks(files, [
    {
      regex: /(?:setAllowUniversalAccessFromFileURLs|allowUniversalAccessFromFileURLs)\s*\(?\s*true/gi,
      title: "WebView universal file access enabled",
      severity: "HIGH",
      recommendation: "Disable universal access from file URLs and restrict local file access."
    },
    {
      regex: /setWebContentsDebuggingEnabled\s*\(\s*true\s*\)/gi,
      title: "WebView debugging enabled",
      severity: "MEDIUM",
      recommendation: "Disable WebView debugging in release builds."
    },
    {
      regex: /javaScriptMode\s*:\s*JavaScriptMode\.unrestricted/gi,
      title: "WebView JavaScript enabled",
      severity: "MEDIUM",
      recommendation: "Enable JavaScript only when necessary and restrict trusted origins."
    },
    {
      regex: /(?:allowFileAccess|setAllowFileAccess)\s*\(?\s*true/gi,
      title: "WebView file access enabled",
      severity: "HIGH",
      recommendation: "Disable unnecessary file access and restrict WebView navigation."
    },
    {
      regex: /https?:\/\/[^"'`\s)]*[?&](?:access_token|refresh_token|token|password|authorization)=/gi,
      title: "Potential sensitive credential in URL query",
      severity: "HIGH",
      recommendation: "Do not place credentials or tokens in URLs; use protected headers or request bodies."
    },
    {
      regex: /(?:getInitialLink|getInitialUri|onLink|onGenerateRoute)\s*\(/gi,
      title: "Deep-link handler requires input validation review",
      severity: "LOW",
      recommendation: "Validate URI scheme, host, path and parameters before processing."
    },
    {
      regex: /<intent-filter[\s\S]*?<\/intent-filter>/gi,
      title: "Android intent filter requires validation review",
      severity: "LOW",
      // The standard MAIN/LAUNCHER filter has no data and is not an input surface.
      skipIf: m => /android\.intent\.action\.MAIN/.test(m) && /android\.intent\.category\.LAUNCHER/.test(m) && !/<data\b/.test(m),
      recommendation: "Review exported status, verified app links and untrusted intent input."
    }
  ], "DEEPLINK", "PLATFORM", "LOW"),
  ["Static analysis cannot prove deep-link validation or WebView navigation restrictions are effective."]
);

// TOOL 13: SCREEN PROTECTION
registerFileScanTool(
  "scan_screen_protection",
  "Inspect screenshot protection, app-switcher privacy and clipboard usage patterns.",
  [".dart", ".kt", ".java", ".swift"],
  files => findingsFromChecks(files, [
    {
      regex: /FLAG_SECURE/g,
      title: "Android screenshot protection implementation detected",
      severity: "LOW",
      recommendation: "Verify FLAG_SECURE is applied to all sensitive screens."
    },
    {
      regex: /(?:willResignActiveNotification|sceneWillResignActive|applicationWillResignActive)/g,
      title: "iOS app lifecycle privacy handling requires review",
      severity: "LOW",
      recommendation: "Verify sensitive content is obscured in the app switcher."
    },
    {
      regex: /Clipboard\.setData/g,
      title: "Clipboard usage requires security review",
      severity: "LOW",
      recommendation: "Avoid copying sensitive information unnecessarily and clear it when appropriate."
    }
  ], "SCREEN", "PLATFORM", "LOW"),
  ["Presence of an API does not prove all sensitive screens are protected; runtime verification is required."]
);

// TOOL 14: AUTHENTICATION AND SESSION
registerFileScanTool(
  "scan_auth_session",
  "Inspect token refresh, logout cleanup and session invalidation patterns.",
  [".dart", ".kt", ".java", ".swift"],
  files => findingsFromChecks(files, [
    {
      regex: /\b(?:refreshAccessToken|refreshToken|refresh_token)\s*\(/gi,
      title: "Token refresh implementation requires review",
      severity: "LOW",
      recommendation: "Verify refresh token rotation, expiry handling and concurrency control."
    },
    {
      regex: /\b(?:logout|signOut|logOut)\s*\(/gi,
      title: "Logout implementation requires cleanup verification",
      severity: "LOW",
      recommendation: "Verify logout clears secure storage, database records and application caches."
    },
    {
      regex: /\b(?:revokeToken|invalidateToken|token\/revoke)\b/gi,
      title: "Potential server-side session invalidation implementation",
      severity: "LOW",
      recommendation: "Verify the server invalidates the session and rejects previously issued tokens."
    }
  ], "AUTH", "AUTH", "LOW"),
  ["Static analysis cannot establish server-side token invalidation or completeness of logout cleanup."]
);

// TOOL 15: CERTIFICATE PINNING
registerFileScanTool(
  "scan_certificate_pinning",
  "Inspect network clients for certificate pinning patterns and TLS validation bypasses.",
  [".dart", ".kt", ".java", ".swift"],
  files => findingsFromChecks(files, [
    {
      regex: /badCertificateCallback\s*=[\s\S]{0,300}?=>\s*true/gi,
      title: "TLS certificate validation bypass detected",
      severity: "CRITICAL",
      recommendation: "Remove permissive certificate callbacks and enforce certificate validation."
    },
    {
      regex: /\b(?:CertificatePinner|pinning|sha256\/|X509TrustManager)\b/gi,
      title: "Potential certificate pinning implementation detected",
      severity: "LOW",
      recommendation: "Verify pin validation, backup pins and certificate rotation."
    }
  ], "PIN", "NETWORK", "LOW"),
  ["Finding pinning-related code does not prove enforcement; runtime bypass testing is not performed."]
);

// TOOL 16: ANALYTICS AND CRASH PII
registerFileScanTool(
  "scan_analytics_crash_pii",
  "Detect potential sensitive data sent to analytics and crash reporting SDKs.",
  [".dart", ".kt", ".java", ".swift"],
  files => findingsFromChecks(files, [
    {
      regex: /(?:setCustomKey|setUserIdentifier|setUserId|logEvent|trackEvent)\s*\([^)]*(?:token|password|email|phone|address|authorization)[^)]*\)/gi,
      title: "Potential personal or sensitive data in analytics or crash reporting",
      severity: "HIGH",
      recommendation: "Do not send credentials or unnecessary personal data to analytics and crash reporting services."
    },
    {
      regex: /\b(?:FirebaseCrashlytics|Crashlytics|FirebaseAnalytics|Sentry)\b/gi,
      title: "Analytics or crash reporting integration requires privacy review",
      severity: "LOW",
      recommendation: "Review event payloads, custom keys, user identifiers and retention settings."
    }
  ], "PII", "PRIVACY", "LOW"),
  ["Static analysis cannot determine the actual payload transmitted to third-party services."]
);

// TOOL 17: DEVICE INTEGRITY
function nativeIntegrityChecks(file, platform) {
  const isAndroid = platform === "android" && /^android\/.*\.(?:kt|java)$/i.test(file.file);
  const isIos = platform === "ios" && /^ios\/.*\.swift$/i.test(file.file);
  if (!isAndroid && !isIos) return [];
  const source = stripCStyleComments(file.raw ?? file.content, true);
  const checks = [];
  const addMatches = regex => {
    for (const match of source.matchAll(regex)) {
      checks.push({ file: file.file, line: getLineNumber(source, match.index) });
    }
  };
  if (isIos) {
    addMatches(/\bIOSSecuritySuite\s*\.\s*amIJailbroken\s*\(/g);
  } else {
    addMatches(/\bRootBeer\s*\([^)]*\)\s*\.\s*isRooted\s*\(/g);
    const declarations = /\b(?:val|var|(?:final\s+)?RootBeer)\s+([A-Za-z_$][\w$]*)\s*(?::\s*RootBeer)?\s*=\s*(?:new\s+)?RootBeer\s*\(/g;
    for (const declaration of source.matchAll(declarations)) {
      const name = declaration[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      addMatches(new RegExp(`\\b${name}\\s*\\.\\s*isRooted\\s*\\(`, "g"));
    }
  }
  return checks;
}

registerFileScanTool(
  "scan_device_integrity",
  "Inspect for root, jailbreak, debugger and emulator detection implementation patterns.",
  [".dart", ".yaml", ".yml", ".kt", ".java", ".swift", ".gradle", ".kts", ".xml", ".plist", ".pbxproj"],
  files => {
    const findings = findingsFromChecks(files, [
      {
        regex: /\b(?:isPhysicalDevice|isEmulator|EmulatorDetector)\b/gi,
        title: "Potential emulator detection implementation",
        severity: "LOW",
        recommendation: "Review emulator detection requirements and limitations."
      },
      {
        regex: /\b(?:isDebuggerAttached|isDebuggerConnected|ptrace)\b/gi,
        title: "Potential debugger detection implementation",
        severity: "LOW",
        recommendation: "Review debugger detection and runtime tampering protections."
      }
    ], "DEVICE", "RESILIENCE", "LOW");

    if (files.some(f => f.file === "pubspec.yaml")) {
      const platforms = [
        { name: "android", label: "Android root", marker: /^android\/.*(?:AndroidManifest\.xml|build\.gradle(?:\.kts)?)$/i },
        { name: "ios", label: "iOS jailbreak", marker: /^ios\/.*(?:Info\.plist|project\.pbxproj)$/i }
      ];
      for (const platform of platforms) {
        if (!files.some(file => platform.marker.test(file.file))) continue;
        const checks = files.flatMap(file => [
          ...nativeIntegrityChecks(file, platform.name),
          ...(file.deviceIntegrityChecks ?? [])
            .filter(check => !check.debugOnly && check.platforms.includes(platform.name) &&
              (!file.file.startsWith("android/") || platform.name === "android") &&
              (!file.file.startsWith("ios/") || platform.name === "ios"))
            .map(check => ({ file: file.file, line: check.line }))
        ]);
        if (checks.length) {
          for (const check of checks) {
            findings.push(makeFinding({
              id: `DEVICE-${findings.length + 1}`,
              title: `Potential ${platform.label} detection implementation`,
              severity: "LOW",
              file: check.file,
              line: check.line,
              recommendation: "Verify the check runs in release builds and assess bypass resistance on a real device.",
              confidence: "LOW",
              masvsCategory: "RESILIENCE"
            }));
          }
        } else {
          findings.push(makeFinding({
            id: `DEVICE-${findings.length + 1}`,
            title: `${platform.label} detection not identified`,
            severity: "MEDIUM",
            file: "pubspec.yaml",
            line: null,
            evidence: "No supported detection API usage was identified for this platform.",
            recommendation: "Review root and jailbreak protections for this platform's risk profile, including any custom or native implementation.",
            confidence: "LOW",
            masvsCategory: "RESILIENCE",
            matchKey: shortHash(`${platform.name}-root-jailbreak-review`)
          }));
        }
      }
    }
    return findings;
  },
  [
    "Detection patterns do not prove functionality or bypass resistance; package maintenance must be reviewed separately.",
    "Detection indicators cover selected Dart package APIs and native RootBeer/IOSSecuritySuite calls only; custom, indirect and other implementations may be missed.",
    "Platform guards are recognized only for direct Platform.isAndroid and Platform.isIOS conditions; static analysis cannot prove runtime reachability."
  ]
);

// TOOL 18: LOCAL DATABASE
registerFileScanTool(
  "scan_local_db",
  "Inspect SQLite and Hive usage for potential sensitive local data storage.",
  [".dart", ".yaml", ".yml", ".gradle", ".kts"],
  files => {
    const findings = [];
    for (const file of files) {
      for (const call of file.sqliteOpenCalls ?? []) {
        if (call.encrypted || call.debugOnly) continue;
        findings.push(makeFinding({
          id: `DB-${findings.length + 1}`,
          title: "Local SQLite database requires encryption review",
          severity: "LOW",
          file: file.file,
          line: call.line,
          evidence: "[SQLite database opened without verifiable encryption]",
          recommendation: "Verify that release database-opening paths use an encrypted implementation with a non-empty key.",
          confidence: "MEDIUM",
          masvsCategory: "STORAGE",
          matchKey: shortHash(`${file.file}:${call.line}`)
        }));
      }
    }
    findings.push(...findingsFromChecks(files, [
      {
        regex: /\b(?:Hive\.openBox|Hive\.openLazyBox)\b/gi,
        title: "Hive local storage requires encryption review",
        severity: "LOW",
        recommendation: "Verify encryption for sensitive boxes and secure encryption-key management."
      },
      {
        regex: /(?:CREATE TABLE|INSERT INTO)[\s\S]{0,200}(?:token|password|secret|email|phone)/gi,
        title: "Potential sensitive database fields",
        severity: "MEDIUM",
        recommendation: "Review database schema and encrypt sensitive records where required."
      }
    ], "DB", "STORAGE", "LOW"));
    return findings;
  },
  [
    "SQLite findings are based on Dart database-opening calls, not dependency declarations.",
    "Database usage does not prove sensitive data is stored; encryption must be verified against runtime data."
  ]
);

// TOOL 19: APK / IPA BINARY SCANNER
server.registerTool(
  "scan_apk_binary",
  {
    description: "Inspect selected APK or IPA archive entries for potential embedded secrets and URLs.",
    inputSchema: { artifactPath: z.string().min(1) }
  },
  async ({ artifactPath }) => {
    try {
      const absolutePath = path.resolve(artifactPath);
      const details = await stat(absolutePath);
      if (!details.isFile()) throw new Error("Artifact path must point to a file.");
      if (![".apk", ".ipa"].includes(path.extname(absolutePath).toLowerCase())) {
        throw new Error("Only APK and IPA artifacts are supported.");
      }
      if (details.size > MAX_ARTIFACT_SIZE) {
        throw new Error("Artifact exceeds the 500 MB scan limit.");
      }

      const { stdout: listing } = await execFileAsync(
        "unzip", ["-Z1", absolutePath],
        { maxBuffer: 10 * 1024 * 1024 }
      );
      const entries = listing.split(/\r?\n/).filter(Boolean);
      const targets = entries.filter(entry =>
        /(?:^|\/)libapp\.so$/i.test(entry) ||
        /(?:^|\/)assets\/.*\.(?:json|xml|plist|txt)$/i.test(entry) ||
        /(?:^|\/)Info\.plist$/i.test(entry)
      ).slice(0, 200);

      const findings = [];
      const skippedEntries = [];
      for (const entry of targets) {
        try {
          const { stdout } = await execFileAsync(
            "unzip", ["-p", absolutePath, entry],
            { encoding: "buffer", maxBuffer: 20 * 1024 * 1024 }
          );
          const content = stdout.toString("latin1");
          const checks = [
            {
              regex: /(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)\s*[:=]\s*["']?[\w./+=-]{8,}/gi,
              title: "Potential hardcoded credential in binary",
              severity: "HIGH",
              category: "CODE"
            },
            {
              regex: /https?:\/\/[^\s"'<>]+/gi,
              title: "Network endpoint found in binary",
              severity: "LOW",
              category: "NETWORK"
            },
            {
              regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
              title: "Private key marker found in binary",
              severity: "CRITICAL",
              category: "CODE"
            }
          ];
          for (const check of checks) {
            for (const match of content.matchAll(check.regex)) {
              findings.push(makeFinding({
                id: `BIN-${findings.length + 1}`,
                title: check.title,
                severity: check.severity,
                file: entry,
                line: null,
                evidence: "[Binary match redacted]",
                recommendation: "Inspect the artifact and remove embedded secrets; keep credentials on trusted server-side systems.",
                masvsCategory: check.category,
                confidence: "LOW"
              }));
            }
          }
        } catch (error) {
          skippedEntries.push({ entry, reason: error.message });
        }
      }

      const report = buildScanReport("APK/IPA binary security scan", findings, [
        "Requires the unzip executable on PATH.",
        "Only selected archive entries are inspected.",
        "Binary string matching cannot reliably detect all secrets.",
        "This is not equivalent to complete jadx, apktool or native IPA analysis.",
        "Encrypted, compressed, obfuscated or dynamically generated values may be missed."
      ]);
      report.artifactPath = absolutePath;
      report.archiveEntriesInspected = targets.length;
      report.totalArchiveEntries = entries.length;
      report.skippedEntries = skippedEntries;
      return textResponse(report);
    } catch (error) {
      return errorResponse(error);
    }
  }
);

// TOOL 20: AZURE CI PIPELINE
registerFileScanTool(
  "scan_ci_pipeline",
  "Inspect Azure DevOps YAML pipelines for secret scanning, dependency scanning and security gates.",
  [".yaml", ".yml"],
  files => {
    // Only real pipeline files; pubspec.yaml, analysis_options.yaml etc. are not pipelines.
    const pipelineFiles = files.filter(f =>
      /azure-pipelines|(^|[\\/])\.?pipelines?[\\/]/i.test(f.file) ||
      /^\s*(trigger|pool|stages|steps):/m.test(f.content));
    const findings = [];
    const checks = [
      {
        name: "Secret scanning",
        regex: /(?:gitleaks|trufflehog|detect-secrets|secret.?scan)/i,
        recommendation: "Add and configure secret scanning and verify that exposed credentials fail the pipeline."
      },
      {
        name: "Dependency scanning",
        regex: /(?:osv-scanner|dependency.?check|pub\s+deps|scan_dependencies|index\.js\s+--cli\s+gate)/i,
        recommendation: "Add dependency vulnerability scanning and define remediation thresholds."
      },
      {
        name: "Security gate",
        regex: /(?:security.?gate|securityGate|failOn.*(?:critical|high)|--cli\s+gate)/i,
        recommendation: "Configure a gate that fails the pipeline for agreed high and critical findings."
      }
    ];

    for (const file of pipelineFiles) {
      for (const check of checks) {
        if (!check.regex.test(file.content)) {
          findings.push(makeFinding({
            id: `CI-${findings.length + 1}`,
            title: `${check.name} not detected in pipeline`,
            severity: "MEDIUM",
            file: file.file,
            line: null,
            evidence: `${check.name} configuration not found`,
            recommendation: check.recommendation,
            masvsCategory: "CODE",
            confidence: "LOW"
          }));
        }
      }
    }
    return findings;
  },
  [
    "Only YAML files are inspected.",
    "Referenced templates and external pipeline tasks may not be visible.",
    "Detected scanning steps are not executed or verified.",
    "Pipeline enforcement requires execution testing."
  ]
);

// TOOL 9: CONSOLIDATED SECURITY REPORT (legacy; run_all_scans is the preferred path)
server.registerTool(
  "generate_security_report",
  {
    description: "Combine Flutter VAPT scanner results, map findings to MASVS categories and append manual testing checklist.",
    inputSchema: {
      projectPath: z.string().min(1),
      scanResults: z.array(z.any())
    }
  },
  async ({ projectPath, scanResults }) => {
    try {
      const root = await validateProjectPath(projectPath);
      const validResults = scanResults.filter(result =>
        result &&
        typeof result.scanType === "string" &&
        Array.isArray(result.findings)
      );

      const findings = validResults.flatMap(result =>
        result.findings
          .filter(item => item && typeof item === "object")
          .map(item => ({
            ...item,
            severity: [
              "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"
            ].includes(item.severity) ? item.severity : "UNKNOWN",
            masvsCategory: item.masvsCategory ?? "CODE"
          }))
      );

      const report = buildScanReport(
        "Flutter VAPT consolidated report",
        findings,
        [
          "Only findings supplied to this tool are included.",
          "This tool does not execute individual scanners.",
          "Dependency scan results have a package-level structure and should also be reviewed in their original output.",
          "Manual, runtime, device and backend testing remain necessary."
        ]
      );

      report.projectPath = root;
      report.toolsExecuted = validResults
        .filter(result => result.status === "COMPLETED")
        .map(result => result.scanType);
      report.scansProvided = validResults.map(result => ({
        scanType: result.scanType,
        status: result.status ?? "STATUS_NOT_PROVIDED",
        findingsCount: result.findings.length
      }));
      report.invalidResultsProvided = scanResults.length - validResults.length;
      report.masvsSummary = Object.fromEntries(
        [...new Set(findings.map(f => f.masvsCategory))].map(category => [
          category,
          findings.filter(f => f.masvsCategory === category).length
        ])
      );
      report.manualSecurityChecklist = MANUAL_SECURITY_CHECKLIST;
      return textResponse(report);
    } catch (error) {
      return errorResponse(error);
    }
  }
);

// Runs every registered scanner plus the dependency scan, entirely server-side.
async function runAllScans(root, { onProgress } = {}) {
  const results = [];
  const total = SCANNERS.size + 2;
  let completed = 0;
  onProgress?.({ completed, total, stage: "Reading project files" });
  const allExtensions = [...new Set([...SCANNERS.values()].flatMap(s => s.extensions))];
  const { files: allFiles, skippedFiles } = await readProjectFiles(root, allExtensions);
  onProgress?.({ completed: ++completed, total, stage: "Project files loaded" });

  for (const [name, scanner] of SCANNERS) {
    let failed = false;
    try {
      const files = allFiles.filter(f =>
        scanner.extensions.includes(path.extname(f.file).toLowerCase()));
      const report = buildScanReport(name, scanner.scanFunction(files, root), scanner.limitations);
      report.skippedFiles = skippedFiles;
      results.push(report);
    } catch (error) {
      failed = true;
      results.push({ scanType: name, status: "FAILED", error: error.message, findings: [] });
    }
    onProgress?.({ completed: ++completed, total, stage: `${name} ${failed ? "failed" : "completed"}` });
  }

  onProgress?.({ completed, total, stage: "Checking dependencies" });
  let dependencyFailed = false;
  try {
    results.push(dependencyResultToScan(await runDependencyScan(root)));
  } catch (error) {
    dependencyFailed = true;
    results.push({ scanType: "scan_dependencies", status: "FAILED", error: error.message, findings: [] });
  }
  onProgress?.({ completed: ++completed, total, stage: `Dependency scan ${dependencyFailed ? "failed" : "completed"}` });
  return results;
}


export { server, validateProjectPath, textResponse, errorResponse, runAllScans };
