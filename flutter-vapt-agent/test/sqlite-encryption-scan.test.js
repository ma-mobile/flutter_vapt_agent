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

async function scanDatabaseFixture(source) {
  const root = await mkdtemp(path.join(tmpdir(), "vapt-sqlite-test-"));
  try {
    await mkdir(path.join(root, "lib"));
    await writeFile(path.join(root, "pubspec.yaml"), [
      "name: sqlite_test",
      "dependencies:",
      "  sqflite: ^2.4.0",
      "  sqflite_sqlcipher: ^3.1.0"
    ].join("\n"));
    await writeFile(path.join(root, "lib", "database.dart"), source);
    await execFileAsync(process.execPath, [scanner, "--cli", "scan", "--project", root], {
      timeout: 60000
    });
    const report = JSON.parse(await readFile(
      path.join(root, ".vapt", "reports", "latest.json"),
      "utf8"
    ));
    return report.findings.filter(
      finding => finding.title === "Local SQLite database requires encryption review"
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test("does not trust an SQLCipher dependency when code opens a plain database", async () => {
  const findings = await scanDatabaseFixture([
    "import 'package:sqflite/sqflite.dart';",
    "Future<void> openDb() async {",
    "  await openDatabase('app.db');",
    "}"
  ].join("\n"));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
});

test("ignores debug-only plain SQLite and accepts a keyed SQLCipher open in release", async () => {
  const findings = await scanDatabaseFixture([
    "import 'package:flutter/foundation.dart';",
    "import 'package:sqflite/sqflite.dart';",
    "import 'package:sqflite_sqlcipher/sqflite.dart' as cipher;",
    "Future<void> openDb(String key) async {",
    "  if (kDebugMode) {",
    "    await openDatabase('debug.db');",
    "  }",
    "  if (!kReleaseMode) await openDatabase('also-debug.db');",
    "  await cipher.openDatabase('release.db', password: key);",
    "}"
  ].join("\n"));
  assert.deepEqual(findings, []);
});

test("reports SQLCipher opens without a configured password", async () => {
  const findings = await scanDatabaseFixture([
    "import 'package:sqflite_sqlcipher/sqflite.dart';",
    "Future<void> openDb() async {",
    "  await openDatabase('app.db');",
    "}"
  ].join("\n"));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
});
