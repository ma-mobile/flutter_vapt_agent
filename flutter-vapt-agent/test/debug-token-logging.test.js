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

test("excludes only token logs inside a direct Flutter debug-mode branch", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "vapt-debug-logging-"));
  try {
    await mkdir(path.join(root, "lib"));
    await writeFile(path.join(root, "pubspec.yaml"), "name: logging_test\n");
    await writeFile(path.join(root, "pubspec.lock"), "packages: {}\n");
    await writeFile(path.join(root, "lib", "logging.dart"), [
      "import 'package:flutter/foundation.dart';",
      "import 'dart:developer';",
      "void example(result) {",
      "  if (kDebugMode) {",
      "    log('refresh token : ${result.credential.refreshToken}');",
      "    log('accessToken token : ${result.credential.accessToken}');",
      "    log('password: $password');",
      "    if (other) { print('ok'); } else { print('token: $token'); }",
      "    schedule(() => log('token: $token'));",
      "  } else { log('token: $token'); }",
      "  if (!kDebugMode) { log('token: $token'); }",
      "  if (!kReleaseMode) { log('token: $token'); }",
      "  if (kDebugMode) log('token: $token'); log('token: $token');",
      "  if (!kDebugMode) {} else { debugPrint('token: $token'); }",
      "}"
    ].join("\n"));
    await writeFile(path.join(root, "lib", "shadow.dart"), [
      "import 'package:flutter/foundation.dart';",
      "void example(bool kDebugMode) {",
      "  if (kDebugMode) log('token: $token');",
      "}"
    ].join("\n"));
    await execFileAsync(process.execPath, [scanner, "--cli", "scan", "--project", root], {
      timeout: 60000
    });
    const report = JSON.parse(await readFile(
      path.join(root, ".vapt", "reports", "latest.json"), "utf8"
    ));
    const logs = report.findings.filter(f => f.title === "Potential sensitive information in application logs");
    assert.deepEqual(logs.filter(f => f.file === "lib/logging.dart").map(f => f.line).sort((a, b) => a - b),
      [7, 9, 10, 11, 12, 13]);
    assert.deepEqual(logs.filter(f => f.file === "lib/shadow.dart").map(f => f.line), [3]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
