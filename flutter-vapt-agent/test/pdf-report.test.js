import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { inflateSync } from "node:zlib";
import { writePdfReport } from "../src/pdf-report.js";

function contentStreams(pdf) {
  const source = pdf.toString("latin1");
  const streams = [];
  for (const match of source.matchAll(/\/Length (\d+)\s*\/Filter \/FlateDecode\s*>>\s*stream\r?\n/g)) {
    const start = match.index + match[0].length;
    const stream = inflateSync(pdf.subarray(start, start + Number(match[1]))).toString("latin1");
    if (stream.includes(" Tm") && stream.includes(" re")) streams.push(stream);
  }
  return streams;
}

function visibleText(stream) {
  return [...stream.matchAll(/\[([^\]]*)\]\s*TJ/g)]
    .map(match => [...match[1].matchAll(/<([0-9a-f]+)>/gi)]
      .map(hex => Buffer.from(hex[1], "hex").toString("latin1")).join(""))
    .join("");
}

function contrast(first, second) {
  const luminance = color => color.map(value =>
    value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4
  ).reduce((sum, value, i) => sum + value * [0.2126, 0.7152, 0.0722][i], 0);
  const values = [luminance(first), luminance(second)].sort((a, b) => b - a);
  return (values[0] + 0.05) / (values[1] + 0.05);
}

test("colors full severity rows with readable text and preserves long location lists", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "vapt-pdf-test-"));
  try {
    const findings = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].map(severity => ({
      severity, title: `${severity} example`, file: "lib/example.dart", line: 1,
      recommendation: "Review this finding.", masvsControls: ["MASVS-STORAGE-1"]
    }));
    for (let i = 0; i < 49; i++) {
      findings.push({
        severity: "HIGH", title: "Repeated database issue",
        file: `lib/really_long_directory_name_for_database_access/another_long_directory/database_location_${String(i).padStart(3, "0")}.dart`,
        line: i + 1, recommendation: `${"Review database encryption. ".repeat(120)}FinalRecommendationMarker`,
        masvsControls: ["MASVS-STORAGE-1"]
      });
    }
    const file = await writePdfReport(root, {
      findings, falsePositives: [], scanErrors: [], generatedAt: "test",
      status: "COMPLETED", totalFindings: findings.length, masvsCoverage: []
    }, root);
    const streams = contentStreams(await readFile(file));
    const text = streams.map(visibleText).join("");
    for (let i = 0; i < 49; i++) {
      assert.ok(text.includes(`database_location_${String(i).padStart(3, "0")}.dart`), `missing location ${i}`);
    }
    assert.ok(text.includes("FinalRecommendationMarker"));
    const tablePages = streams.map(visibleText).filter(value => value.includes("SeverityFindingLocationMASVSRecommendation"));
    assert.ok(tablePages.length > 1);
    assert.ok(tablePages.every(value => value.length > "SeverityFindingLocationMASVSRecommendation".length));
    assert.ok(tablePages.slice(1).some(value => value.includes("Repeated database issue (continued)")));

    const cells = [...streams[0].matchAll(
      /([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+) re\s*\/DeviceRGB cs\s*([\d.]+) ([\d.]+) ([\d.]+) scn\s*\/DeviceRGB CS\s*[\d.]+ [\d.]+ [\d.]+ SCN\s*B\s*\/DeviceRGB cs\s*([\d.]+) ([\d.]+) ([\d.]+) scn/g
    )].map(match => ({
      y: match[2], width: Number(match[3]),
      background: match.slice(5, 8).map(Number), text: match.slice(8, 11).map(Number)
    }));
    const rows = [...new Set(cells.map(cell => cell.y))]
      .map(y => cells.filter(cell => cell.y === y))
      .filter(row => row.length === 5 && row.map(cell => cell.width).join(",") === "58,145,98,72,122");
    assert.ok(rows.length >= 6);
    for (const row of rows.slice(1, 6)) {
      for (const cell of row) {
        assert.deepEqual(cell.background, row[0].background);
        assert.ok(contrast(cell.background, cell.text) >= 4.5);
      }
    }
    const [, high, , low] = rows.slice(1, 6);
    assert.ok(high[0].background[0] > high[0].background[1]);
    assert.ok(low[0].background[2] > low[0].background[0]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
