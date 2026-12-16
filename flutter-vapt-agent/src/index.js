import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import * as z from "zod/v4";
import {
  readFile,
  readdir,
  stat,
  writeFile,
  mkdir
} from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { promisify, parseArgs } from "node:util";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import PDFDocument from "pdfkit";
import { createWriteStream } from "node:fs";
import { calculateBaseScore } from "cvss4";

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

// Always forward slashes so fingerprints, baselines and triage match between Windows dev machines and Linux CI agents.
function toPosix(p) {
  return p.split(path.sep).join("/");
}

// Blanks out comments (keeps every other character offset and all newlines, so line numbers stay correct).
// String literals are respected, so "https://..." is never mistaken for a comment.
const C_STYLE_EXTENSIONS = new Set([".dart", ".kt", ".java", ".swift", ".gradle", ".kts"]);
const XML_STYLE_EXTENSIONS = new Set([".xml", ".plist"]);

function blank(text) {
  return text.replace(/[^\r\n]/g, " ");
}

function stripCStyleComments(src) {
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
      out += src.slice(i, j);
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
        if (check.skipIf?.(match[0])) continue;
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
      masvsCategory: "PRIVACY"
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
registerFileScanTool(
  "scan_device_integrity",
  "Inspect for root, jailbreak, debugger and emulator detection implementation patterns.",
  [".dart", ".yaml", ".yml", ".kt", ".java", ".swift"],
  files => findingsFromChecks(files, [
    {
      regex: /\b(?:jailbreak|isJailbroken|JailbreakDetection)\b/gi,
      title: "Potential jailbreak detection implementation",
      severity: "LOW",
      recommendation: "Verify jailbreak detection and assess bypass resistance."
    },
    {
      regex: /\b(?:isRooted|rootBeer|RootDetection|checkForRoot)\b/gi,
      title: "Potential root detection implementation",
      severity: "LOW",
      recommendation: "Verify root detection and assess bypass resistance."
    },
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
  ], "DEVICE", "RESILIENCE", "LOW"),
  ["Detection patterns do not prove functionality or bypass resistance; package maintenance must be reviewed separately."]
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

function shortHash(text) {
  return createHash("sha256")
    .update(String(text).replace(/\s+/g, " ").trim())
    .digest("hex")
    .slice(0, 12);
}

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

const FLUTTER_FP_REFERENCE = "https://docs.flutter.dev/reference/security-false-positives";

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

const PDF_SEVERITY_COLORS = {
  CRITICAL: "#7f1d1d", HIGH: "#dc2626", MEDIUM: "#f97316", LOW: "#2563eb", UNKNOWN: "#4b5563"
};

function pdfLocation(root, finding) {
  if (!finding.file) return "-";
  return `${toPosix(path.relative(root, path.resolve(root, finding.file)))}${finding.line ? `:${finding.line}` : ""}`;
}

const PDF_MAX_LOCATIONS_PER_ROW = 35;

// Collapses findings with the same title and severity into one entry listing every distinct location.
function groupFindingsForPdf(root, findings) {
  const groups = new Map();
  for (const finding of findings) {
    const key = `${finding.severity}|${finding.title}`;
    let group = groups.get(key);
    if (!group) {
      group = { finding, locations: new Set(), masvs: new Set() };
      groups.set(key, group);
    }
    group.locations.add(pdfLocation(root, finding));
    for (const control of finding.masvsControls ?? []) group.masvs.add(control);
  }
  return [...groups.values()].map(group => ({
    finding: group.finding,
    locations: [...group.locations],
    masvs: [...group.masvs]
  }));
}

// One row per group; long location lists continue on extra rows so a row never outgrows a page.
function pdfLocationChunks(locations) {
  const chunks = [];
  for (let i = 0; i < locations.length; i += PDF_MAX_LOCATIONS_PER_ROW) {
    chunks.push(locations.slice(i, i + PDF_MAX_LOCATIONS_PER_ROW).map(l => `\u2022 ${l}`).join("\n"));
  }
  return chunks;
}

// Draws a bordered table, repeating the header row on every page. The first cell of each row uses row.color.
function drawPdfTable(doc, { headers, colWidths, rows }) {
  const tableX = doc.page.margins.left;
  const cellPadding = 4;

  const drawHeader = () => {
    let x = tableX;
    const y = doc.y;
    headers.forEach((header, i) => {
      doc.rect(x, y, colWidths[i], 22).fillAndStroke("#e5e7eb", "#9ca3af");
      doc.fillColor("#111827").font("Helvetica-Bold").fontSize(8)
        .text(header, x + cellPadding, y + 6, { width: colWidths[i] - cellPadding * 2 });
      x += colWidths[i];
    });
    doc.y = y + 22;
  };

  drawHeader();
  for (const row of rows) {
    const heights = row.cells.map((value, i) => {
      doc.font(i === 0 ? "Helvetica-Bold" : "Helvetica").fontSize(7.5);
      return doc.heightOfString(value, { width: colWidths[i] - cellPadding * 2, lineGap: 1 });
    });
    const rowHeight = Math.max(24, ...heights.map(height => height + cellPadding * 2));
    if (doc.y + rowHeight > doc.page.height - doc.page.margins.bottom) {
      doc.addPage();
      doc.y = doc.page.margins.top;
      drawHeader();
    }

    let x = tableX;
    const y = doc.y;
    row.cells.forEach((value, i) => {
      doc.rect(x, y, colWidths[i], rowHeight).fillAndStroke("#ffffff", "#9ca3af");
      doc.fillColor(i === 0 ? (row.color ?? "#000000") : "#111827")
        .font(i === 0 ? "Helvetica-Bold" : "Helvetica")
        .fontSize(7.5)
        .text(value, x + cellPadding, y + cellPadding, {
          width: colWidths[i] - cellPadding * 2,
          height: rowHeight - cellPadding * 2,
          lineGap: 1
        });
      x += colWidths[i];
    });
    doc.y = y + rowHeight;
  }
}

const PRE_RELEASE_CHECKLIST = [
  ["Logging and configuration", "No sensitive logging in release.", "Partial"],
  ["Logging and configuration", "No request/response body logging in release.", "Partial"],
  ["Logging and configuration", "No secrets or private keys in source/assets.", "Partial"],
  ["Logging and configuration", "No internal IP disclosure in release.", "Manual"],
  ["Logging and configuration", "No debug endpoints or credentials.", "Partial"],
  ["Logging and configuration", "Remote Config contains no secrets.", "Manual"],
  ["Storage and cryptography", "Tokens stored in secure storage.", "Partial"],
  ["Storage and cryptography", "Sensitive databases encrypted.", "Manual"],
  ["Storage and cryptography", "No sensitive files in external storage.", "Partial"],
  ["Storage and cryptography", "Temporary files cleaned.", "Manual"],
  ["Storage and cryptography", "Logout clears user-specific sensitive data.", "Manual"],
  ["Storage and cryptography", "No AES-ECB.", "Static indicators"],
  ["Storage and cryptography", "No unauthenticated AES-CBC.", "Partial"],
  ["Storage and cryptography", "No MD5/SHA-1 for security.", "Static indicators"],
  ["Storage and cryptography", "No insecure Random().", "Static indicators"],
  ["Storage and cryptography", "No static encryption IVs/nonces.", "Partial"],
  ["Storage and cryptography", "Encryption key lifecycle reviewed.", "Manual"],
  ["SQL and API", "Parameterized SQL queries only.", "Partial"],
  ["SQL and API", "No SQL injection.", "Partial"],
  ["SQL and API", "No IDOR/BOLA.", "Manual"],
  ["SQL and API", "No authorization bypass.", "Manual"],
  ["SQL and API", "No mass assignment.", "Manual"],
  ["SQL and API", "No excessive data exposure.", "Manual"],
  ["SQL and API", "API rate limiting reviewed.", "Manual"],
  ["SQL and API", "API replay and duplicate submission tested.", "Manual"],
  ["SQL and API", "Server-side validation verified.", "Manual"],
  ["Network and WebView", "HTTPS enforced.", "Partial"],
  ["Network and WebView", "Android cleartext disabled.", "Partial"],
  ["Network and WebView", "iOS ATS configured.", "Partial"],
  ["Network and WebView", "SSL pinning implemented where required.", "Partial"],
  ["Network and WebView", "Backup pin and rotation plan documented.", "Manual"],
  ["Network and WebView", "Invalid certificates rejected.", "Partial"],
  ["Network and WebView", "No insecure WebView navigation.", "Partial"],
  ["Network and WebView", "No unrestricted JavaScript bridges.", "Manual"],
  ["Network and WebView", "No sensitive tokens in URLs.", "Static indicators"],
  ["Android", "allowBackup=false and backup rules reviewed.", "Partial"],
  ["Android", "No debuggable release components.", "Partial"],
  ["Android", "Exported components and providers reviewed.", "Partial"],
  ["Android", "FileProvider paths restricted.", "Manual"],
  ["Android", "Minimal permissions.", "Partial"],
  ["Android", "minSdk meets project security policy; targetSdk current.", "Partial"],
  ["Android", "APK signing verified.", "Manual"],
  ["Android", "Screenshot restrictions implemented where needed.", "Partial"],
  ["Android", "Deep links and intent injection tested.", "Partial"],
  ["iOS", "ATS configured.", "Partial"],
  ["iOS", "Keychain accessibility reviewed.", "Manual"],
  ["iOS", "Sensitive files excluded from iCloud.", "Manual"],
  ["iOS", "Info.plist and entitlements reviewed.", "Partial"],
  ["iOS", "Universal Links and custom URL schemes tested.", "Partial"],
  ["iOS", "Debug symbols stripped.", "Partial"],
  ["iOS", "Unnecessary frameworks reviewed.", "Manual"],
  ["iOS", "Screenshot and app-switcher leakage tested.", "Partial"],
  ["Authentication and runtime", "Authentication bypass and session expiration tested.", "Manual"],
  ["Authentication and runtime", "Token invalidation and refresh handling tested.", "Manual"],
  ["Authentication and runtime", "Biometric bypass tested.", "Manual"],
  ["Authentication and runtime", "Root/jailbreak detection policy implemented.", "Partial"],
  ["Authentication and runtime", "Runtime manipulation and Frida/Objection assessment performed.", "Manual"],
  ["Authentication and runtime", "Server-side attestation enforced where applicable.", "Manual"],
  ["Offline and business logic", "Offline database protection verified.", "Partial"],
  ["Offline and business logic", "Cross-user data access and account switching tested.", "Manual"],
  ["Offline and business logic", "Duplicate/out-of-order synchronization and replay tested.", "Manual"],
  ["Offline and business logic", "Workflow authorization and unauthorized approval tested.", "Manual"],
  ["Build and dependencies", "R8 and resource shrinking enabled.", "Partial"],
  ["Build and dependencies", "Release obfuscation and split debug information configured.", "Partial"],
  ["Build and dependencies", "iOS symbols stripped.", "Partial"],
  ["Build and dependencies", "Dependency vulnerabilities and third-party SDKs reviewed.", "Partial"],
  ["Build and dependencies", "MobSF scan completed.", "Manual"],
  ["Build and dependencies", "Previous VAPT findings regression-tested.", "Manual"],
  ["Build and dependencies", "No unresolved critical/high findings without approved risk acceptance.", "Partial"]
];

const CHECKLIST_FINDING_MATCHERS = [
  { check: /sensitive logging|request\/response body logging/i, finding: /application logs|API response or request data logging|Dio logging interceptor/i },
  { check: /secrets or private keys|debug endpoints or credentials/i, finding: /hardcoded credential|hardcoded password|private key|cryptographic key|debug endpoint/i },
  { check: /Tokens stored in secure storage|Sensitive databases encrypted/i, finding: /sensitive data in SharedPreferences|sensitive value stored in preferences|sensitive data in GetStorage|sensitive data in Hive|sensitive data in local file|sensitive database fields/i },
  { check: /external storage/i, finding: /external storage|shared external storage/i },
  { check: /AES-ECB/i, finding: /ECB encryption/i },
  { check: /AES-CBC/i, finding: /AES-CBC/i },
  { check: /MD5\/SHA-1/i, finding: /MD5 usage|SHA-1 usage/i },
  { check: /Random\(\)/i, finding: /random generator/i },
  { check: /IVs\/nonces/i, finding: /static encryption IV or nonce/i },
  { check: /Parameterized SQL|SQL injection/i, finding: /SQL injection/i },
  { check: /HTTPS enforced|Android cleartext/i, finding: /Insecure HTTP URL|cleartext traffic/i },
  { check: /iOS ATS/i, finding: /iOS arbitrary network loads|iOS insecure HTTP exception/i },
  { check: /invalid certificates/i, finding: /certificate validation (?:bypass|disabled)/i },
  { check: /tokens in URLs/i, finding: /credential in URL query/i },
  { check: /allowBackup/i, finding: /Android backup/i },
  { check: /debuggable release/i, finding: /debuggable enabled|Debuggable configuration/i },
  { check: /Exported components|Content Providers/i, finding: /Exported Android component/i },
  { check: /Minimal permissions/i, finding: /permission requires justification|external storage/i },
  { check: /minSdk/i, finding: /minimum SDK/i },
  { check: /deep links|intent injection/i, finding: /Deep-link handler|intent filter requires/i },
  { check: /symbols stripped/i, finding: /iOS release binary stripping/i },
  { check: /R8 and resource shrinking/i, finding: /minification disabled|resource shrinking disabled/i },
  { check: /obfuscation and split debug/i, finding: /omit obfuscation|omit split debug/i },
  { check: /dependency vulnerabilities/i, finding: /dependency/i }
];

function getChecklistStatus(report, item, coverage) {
  const rule = CHECKLIST_FINDING_MATCHERS.find(candidate => candidate.check.test(item));
  if (!rule || report.scanErrors.length) return "Partially Passed";
  const matches = report.findings.filter(finding => rule.finding.test(finding.title));
  if (matches.some(finding => ["CRITICAL", "HIGH"].includes(finding.severity))) return "Failed";
  if (matches.length || coverage !== "Static indicators") return "Partially Passed";
  return "Passed";
}

// Writes <ProjectName>_vapt_report.pdf into outDir and returns its path.
async function writePdfReport(root, report, outDir, gate = null) {
  const projectName = path.basename(root);
  const safeName = projectName.replace(/[^A-Za-z0-9._-]+/g, "_");
  const file = path.join(outDir, `${safeName}_vapt_report.pdf`);
  await mkdir(outDir, { recursive: true });

  const doc = new PDFDocument({ margin: 50, size: "A4", info: { Title: `VAPT Report - ${projectName}` } });
  const done = new Promise((resolve, reject) => {
    const stream = createWriteStream(file);
    stream.on("finish", resolve);
    stream.on("error", reject);
    doc.on("error", reject);
    doc.pipe(stream);
  });

  doc.font("Helvetica-Bold").fontSize(20).text(`Flutter VAPT Report: ${projectName}`);
  doc.font("Helvetica").fontSize(10).fillColor("#444")
    .text(`Project path: ${root}`)
    .text(`Generated: ${report.generatedAt}`)
    .text(`Status: ${report.status}`);
  if (gate) doc.text(`Security gate: ${gate.decision} (blocking ${gate.counts.blocking}, warnings ${gate.counts.warnings}, waived ${gate.counts.waived})`);
  doc.moveDown();

  const groupedFindings = groupFindingsForPdf(root, report.findings);
  const groupedSeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  for (const group of groupedFindings) {
    groupedSeverity[Object.hasOwn(groupedSeverity, group.finding.severity) ? group.finding.severity : "UNKNOWN"]++;
  }
  const falsePositiveGroups = groupFindingsForPdf(root, report.falsePositives ?? []).length;

  doc.fillColor("#000").font("Helvetica-Bold").fontSize(14).text("Summary");
  doc.font("Helvetica").fontSize(11)
    .text(`Total findings: ${groupedFindings.length}`)
    .text(`Critical ${groupedSeverity.CRITICAL} | High ${groupedSeverity.HIGH} | Medium ${groupedSeverity.MEDIUM} | Low ${groupedSeverity.LOW} | Unknown ${groupedSeverity.UNKNOWN}`)
    .text(`Known false positives (listed separately): ${falsePositiveGroups}`);
  doc.fontSize(9).fillColor("#444")
    .text(`Findings with the same title and severity are counted once. Total occurrences across the project: ${report.totalFindings}.`);
  doc.fillColor("#000").fontSize(11);
  if (report.scanErrors.length) {
    doc.moveDown(0.5).font("Helvetica-Bold").text("Scanner errors");
    doc.font("Helvetica");
    for (const e of report.scanErrors) doc.text(`- ${e.scanType}: ${e.error}`);
  }
  doc.moveDown();

  doc.font("Helvetica-Bold").fontSize(14).text("Findings");
  doc.moveDown(0.3);
  if (!report.findings.length) doc.font("Helvetica").fontSize(11).text("No findings.");
  else {
    drawPdfTable(doc, {
      headers: ["Severity", "Finding", "Location", "MASVS", "Recommendation"],
      colWidths: [58, 145, 98, 72, 122],
      rows: groupFindingsForPdf(root, report.findings).flatMap(({ finding: f, locations, masvs }) =>
        pdfLocationChunks(locations).map((chunk, index) => ({
          color: PDF_SEVERITY_COLORS[f.severity],
          cells: [
            f.severity,
            index === 0
              ? `${f.title}${locations.length > 1 ? ` (${locations.length} locations)` : ""}${f.description ? `\n${f.description}` : ""}`
              : `${f.title} (continued)`,
            chunk,
            index === 0 ? masvs.join(", ") || "-" : "",
            index === 0 ? f.recommendation || "-" : ""
          ]
        })))
    });
  }

  const falsePositives = report.falsePositives ?? [];
  doc.addPage().font("Helvetica-Bold").fontSize(14).fillColor("#000").text("Known false positives (excluded from findings and gate)");
  doc.moveDown(0.3).font("Helvetica").fontSize(9).fillColor("#444")
    .text(`Reference: ${FLUTTER_FP_REFERENCE}`);
  doc.moveDown(0.3);
  if (!falsePositives.length) doc.fillColor("#000").fontSize(11).text("None detected.");
  else {
    drawPdfTable(doc, {
      headers: ["Severity", "Finding", "Location", "Why it is a false positive"],
      colWidths: [58, 145, 98, 194],
      rows: groupFindingsForPdf(root, falsePositives).flatMap(({ finding: f, locations }) =>
        pdfLocationChunks(locations).map((chunk, index) => ({
          color: "#6b7280",
          cells: [
            f.severity,
            index === 0 ? f.title : `${f.title} (continued)`,
            chunk,
            index === 0
              ? `${f.falsePositive.reason}${f.falsePositive.obsolete ? " (obsolete concern)" : ""} [${f.falsePositive.ruleId}]`
              : ""
          ]
        })))
    });
  }

  doc.addPage().font("Helvetica-Bold").fontSize(14).fillColor("#000").text("Pre-release security checklist");
  doc.moveDown(0.3).font("Helvetica").fontSize(9).fillColor("#444")
    .text("Adapted from the Flutter Secure Coding skill. Passed means no indicator was detected by an automated-only check. Partially Passed means coverage is limited or manual verification remains. Failed means a related High/Critical finding was detected. These statuses are not proof of security.");
  doc.moveDown(0.3);
  drawPdfTable(doc, {
    headers: ["Status", "Area", "Checklist item", "Coverage"],
    colWidths: [80, 95, 235, 85],
    rows: PRE_RELEASE_CHECKLIST.map(([area, item, coverage]) => {
      const status = getChecklistStatus(report, item, coverage);
      return {
        color: ({
          "Passed": "#15803d",
          "Partially Passed": "#b45309",
          "Failed": "#dc2626"
        })[status],
        cells: [status, area, item, coverage]
      };
    })
  });

  doc.addPage().font("Helvetica-Bold").fontSize(14).fillColor("#000").text("MASVS coverage");
  doc.moveDown(0.3).font("Helvetica").fontSize(9);
  for (const m of report.masvsCoverage) {
    doc.text(`${m.control}: ${m.automatedIndicators ? "automated indicators" : "no automated checks"}, findings ${m.findings}, manual tests ${m.manualTests.join(", ") || "-"}`);
  }

  doc.end();
  await done;
  return file;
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
      "fail-on-new": { type: "boolean", default: false }
    }
  });
  const command = positionals[0] ?? "gate";
  const root = await deps.validateProjectPath(values.project);
  const outDir = values.out ? path.resolve(values.out) : path.join(root, "vapt-report");
  const baselineFile = values.baseline ? path.resolve(root, values.baseline) : undefined;

  if (!["gate", "scan", "baseline"].includes(command)) {
    throw new Error(`Unknown command '${command}'. Use: gate | scan | baseline`);
  }

  const report = await scanProject(root, deps);
  await writeJson(path.join(outDir, "latest.json"), report);
  // Also keep a copy in the project so triage_finding and the MCP tools see the same data.
  await writeJson(path.join(root, REPORT_DEFAULT), report);

  if (command === "scan") {
    const pdfFile = await writePdfReport(root, report, outDir);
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

// Runs every registered scanner plus the dependency scan, entirely server-side.
async function runAllScans(root) {
  const results = [];
  const allExtensions = [...new Set([...SCANNERS.values()].flatMap(s => s.extensions))];
  const { files: allFiles, skippedFiles } = await readProjectFiles(root, allExtensions);

  for (const [name, scanner] of SCANNERS) {
    try {
      const files = allFiles.filter(f =>
        scanner.extensions.includes(path.extname(f.file).toLowerCase()));
      const report = buildScanReport(name, scanner.scanFunction(files, root), scanner.limitations);
      report.skippedFiles = skippedFiles;
      results.push(report);
    } catch (error) {
      results.push({ scanType: name, status: "FAILED", error: error.message, findings: [] });
    }
  }

  try {
    results.push(dependencyResultToScan(await runDependencyScan(root)));
  } catch (error) {
    results.push({ scanType: "scan_dependencies", status: "FAILED", error: error.message, findings: [] });
  }
  return results;
}

const governanceDeps = { runAllScans, validateProjectPath, textResponse, errorResponse };
registerGovernanceTools(server, governanceDeps);

// node index.js --cli gate ...  runs in CI; otherwise start the MCP server on stdio.
if (process.argv.includes("--cli")) {
  try {
    await runCli(process.argv.slice(2).filter(arg => arg !== "--cli"), governanceDeps);
  } catch (error) {
    console.error(`VAPT agent failed: ${error.message}`);
    process.exitCode = 2;
  }
} else {
  await serveStdio(() => server);
}