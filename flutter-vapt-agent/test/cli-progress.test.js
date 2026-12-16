import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const scanner = fileURLToPath(new URL("../src/index.js", import.meta.url));

test("CLI scan reports stage progress separately from the report and supports quiet mode", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "vapt-progress-test-"));
  try {
    await mkdir(path.join(root, "lib"));
    await writeFile(path.join(root, "pubspec.yaml"), "name: progress_test\n");
    await writeFile(path.join(root, "lib", "main.dart"), "void main() {}\n");
    const args = [scanner, "--cli", "scan", "--project", root];
    const first = await execFileAsync(process.execPath, args, { timeout: 60000 });
    const percentages = [...first.stderr.matchAll(/^Scanning: (\d+)%/gm)].map(match => Number(match[1]));
    assert.equal(percentages[0], 0);
    assert.equal(percentages.at(-1), 100);
    assert.ok(percentages.every((value, i) => value >= 0 && value <= 100 && (i === 0 || value >= percentages[i - 1])));
    assert.match(first.stderr, /Checking dependencies/);
    assert.match(first.stderr, /Dependency scan failed/);
    assert.match(first.stderr, /Generating PDF report/);
    assert.doesNotMatch(first.stdout, /Scanning: \d+%/);
    assert.match(first.stdout, /PDF report:/);
    const report = JSON.parse(await readFile(path.join(root, ".vapt", "reports", "latest.json"), "utf8"));
    assert.ok(report.scanErrors.some(error => error.scanType === "scan_dependencies"));

    await writeFile(path.join(root, "pubspec.lock"), "packages: {}\n");
    const quiet = await execFileAsync(process.execPath, [...args, "--no-progress"], { timeout: 60000 });
    assert.equal(quiet.stderr, "");
    assert.match(quiet.stdout, /PDF report:/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
