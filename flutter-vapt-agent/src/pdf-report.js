import path from "node:path";
import { mkdir } from "node:fs/promises";
import { createWriteStream } from "node:fs";
import PDFDocument from "pdfkit";
import { FLUTTER_FP_REFERENCE, toPosix } from "./utils.js";

const PDF_SEVERITY_COLORS = {
  CRITICAL: "#7f1d1d", HIGH: "#991b1b", MEDIUM: "#9a3412", LOW: "#1e40af", UNKNOWN: "#374151"
};

const PDF_SEVERITY_BACKGROUNDS = {
  CRITICAL: "#fecaca", HIGH: "#fee2e2", MEDIUM: "#ffedd5", LOW: "#dbeafe", UNKNOWN: "#f3f4f6"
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

function drawPdfTable(doc, { headers, colWidths, rows }) {
  const tableX = doc.page.margins.left;
  const cellPadding = 4;
  const fontSize = 8.5;
  const headerHeight = 24;

  const cellHeight = (value, i) => {
    doc.font(i === 0 ? "Helvetica-Bold" : "Helvetica").fontSize(fontSize);
    return doc.heightOfString(value, { width: colWidths[i] - cellPadding * 2, lineGap: 1 });
  };

  const splitCell = (value, i, maxHeight) => {
    if (!value || cellHeight(value, i) <= maxHeight) return [value, ""];
    let low = 1;
    let high = value.length;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if (cellHeight(value.slice(0, mid), i) <= maxHeight) low = mid;
      else high = mid - 1;
    }
    let end = low;
    const newline = value.lastIndexOf("\n", end - 1);
    if (newline > end / 2) {
      end = newline + 1;
    } else {
      const boundary = value.slice(0, end).search(/\s+\S*$/);
      if (boundary > end / 2) end = boundary + 1;
    }
    if (end < value.length && /[\uD800-\uDBFF]/.test(value[end - 1])) end--;
    return [value.slice(0, end), value.slice(end)];
  };

  const drawHeader = () => {
    let x = tableX;
    const y = doc.y;
    headers.forEach((header, i) => {
doc.rect(x, y, colWidths[i], headerHeight).fillAndStroke("#F1F5F9", "#9ca3af");
doc.fillColor("#0F172A").font("Helvetica-Bold").fontSize(9)
        .text(header, x + cellPadding, y + 6, { width: colWidths[i] - cellPadding * 2 });
      x += colWidths[i];
    });
    doc.y = y + headerHeight;
  };

  const nextPage = () => {
    doc.addPage();
    doc.y = doc.page.margins.top;
    drawHeader();
  };

  drawHeader();
  for (const row of rows) {
    let remaining = row.cells;
    let continuation = false;
    do {
      const bottom = doc.page.height - doc.page.margins.bottom;
      const maxPageHeight = bottom - doc.page.margins.top - headerHeight;
      const neededHeight = Math.max(24, ...remaining.map((value, i) => cellHeight(value, i) + cellPadding * 2));
      if (doc.y + neededHeight > bottom && doc.y > doc.page.margins.top + headerHeight) nextPage();

      const fragments = remaining.map((value, i) => splitCell(value, i, maxPageHeight - cellPadding * 2));
      const cells = fragments.map(([value]) => value);
      remaining = fragments.map(([, rest]) => rest);
      if (continuation && row.continuationTitle) {
        if (!cells[0]) cells[0] = row.cells[0];
        const title = `${row.continuationTitle} (continued)`;
        if (!cells[1] && cellHeight(title, 1) <= maxPageHeight - cellPadding * 2) cells[1] = title;
      }
      const rowHeight = Math.max(24, ...cells.map((value, i) => cellHeight(value, i) + cellPadding * 2));
      let x = tableX;
      const y = doc.y;
      cells.forEach((value, i) => {
        doc.rect(x, y, colWidths[i], rowHeight).fillAndStroke(row.background ?? "#ffffff", "#9ca3af");
        doc.fillColor(i === 0 ? (row.color ?? "#000000") : "#111827")
          .font(i === 0 ? "Helvetica-Bold" : "Helvetica")
          .fontSize(fontSize)
          .text(value, x + cellPadding, y + cellPadding, {
            width: colWidths[i] - cellPadding * 2,
            height: rowHeight - cellPadding * 2,
            lineGap: 1
          });
        x += colWidths[i];
      });
      doc.y = y + rowHeight;
      if (remaining.some(Boolean)) {
        continuation = true;
        nextPage();
      }
    } while (remaining.some(Boolean));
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
          background: PDF_SEVERITY_BACKGROUNDS[f.severity] ?? PDF_SEVERITY_BACKGROUNDS.UNKNOWN,
          continuationTitle: f.title,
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


export { writePdfReport };
