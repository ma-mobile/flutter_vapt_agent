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

async function scanFixture(source, platforms = ["android", "ios"], native = {}) {
  const root = await mkdtemp(path.join(tmpdir(), "vapt-jailbreak-test-"));
  try {
    await mkdir(path.join(root, "lib"));
    await writeFile(path.join(root, "pubspec.yaml"), "name: app\ndependencies:\n  safe_device: any\n");
    await writeFile(path.join(root, "pubspec.lock"), "packages: {}\n");
    await writeFile(path.join(root, "lib", "main.dart"), source);
    if (platforms.includes("android")) {
      await mkdir(path.join(root, "android", "app", "src", "main"), { recursive: true });
      await writeFile(path.join(root, "android", "app", "src", "main", "AndroidManifest.xml"), "<manifest />");
      if (native.android) {
        await writeFile(path.join(root, "android", "app", "src", "main", "Main.kt"), native.android);
      }
    }
    if (platforms.includes("ios")) {
      await mkdir(path.join(root, "ios", "Runner"), { recursive: true });
      await writeFile(path.join(root, "ios", "Runner", "Info.plist"), "<plist />");
      if (native.ios) await writeFile(path.join(root, "ios", "Runner", "AppDelegate.swift"), native.ios);
    }
    await execFileAsync(process.execPath, [scanner, "--cli", "scan", "--project", root, "--no-progress"], {
      timeout: 60000
    });
    const report = JSON.parse(await readFile(path.join(root, ".vapt", "reports", "latest.json"), "utf8"));
    return report.findings.filter(f => f.scanType === "scan_device_integrity");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test("imports, unrelated getters and strings do not count as detection", async () => {
  const findings = await scanFixture([
    "import 'package:safe_device/safe_device.dart';",
    "import 'package:root_checker_plus/root_checker_plus.dart';",
    "void check() {",
    "  SafeDevice.isRealDevice;",
    "  final unused = RootCheckerPlus.isJailbreak;",
    "  print('SafeDevice.isJailBroken');",
    "  // SafeDevice.isJailBroken;",
    "}"
  ].join("\n"));
  assert.deepEqual(findings.map(f => f.title).sort(), [
    "Android root detection not identified",
    "iOS jailbreak detection not identified"
  ]);
});

test("limits evidence to the guarded platform and ignores debug-only checks", async () => {
  const findings = await scanFixture([
    "import 'dart:io';",
    "import 'package:flutter/foundation.dart';",
    "import 'package:safe_device/safe_device.dart' as safe;",
    "void check() {",
    "  if (Platform.isAndroid) { safe.SafeDevice.isJailBroken; }",
    "  if (kDebugMode) { safe.SafeDevice.isJailBroken; }",
    "}"
  ].join("\n"));
  assert.ok(findings.some(f => f.title === "Potential Android root detection implementation" && f.line === 5));
  assert.ok(findings.some(f => f.title === "iOS jailbreak detection not identified"));
  assert.ok(!findings.some(f => f.title === "Potential iOS jailbreak detection implementation"));
});

test("recognizes platform-specific calls without treating one platform as the other", async () => {
  const findings = await scanFixture([
    "import 'package:root_checker_plus/root_checker_plus.dart';",
    "void check() { RootCheckerPlus.isJailbreak(); }"
  ].join("\n"));
  assert.ok(findings.some(f => f.title === "Android root detection not identified"));
  assert.ok(findings.some(f => f.title === "Potential iOS jailbreak detection implementation"));
});

test("reports only platforms present in the project", async () => {
  const findings = await scanFixture("void main() {}", ["android"]);
  assert.deepEqual(findings.map(f => f.title), ["Android root detection not identified"]);
});

test("recognizes cross-platform getter usage for both platforms", async () => {
  const findings = await scanFixture([
    "import 'package:flutter_jailbreak_detection/flutter_jailbreak_detection.dart';",
    "void check() { FlutterJailbreakDetection.jailbroken; }"
  ].join("\n"));
  assert.deepEqual(findings.map(f => f.title).sort(), [
    "Potential Android root detection implementation",
    "Potential iOS jailbreak detection implementation"
  ]);
});

test("recognizes native calls but not strings or imports for the other platform", async () => {
  const findings = await scanFixture("void main() {}", ["android", "ios"], {
    android: [
      "val rootBeer = RootBeer(context)",
      "val rooted = rootBeer.isRooted()",
      "val text = \"IOSSecuritySuite.amIJailbroken()\""
    ].join("\n"),
    ios: [
      "import IOSSecuritySuite",
      "// IOSSecuritySuite.amIJailbroken()",
      "let text = \"IOSSecuritySuite.amIJailbroken()\""
    ].join("\n")
  });
  assert.ok(findings.some(f => f.title === "Potential Android root detection implementation"));
  assert.ok(findings.some(f => f.title === "iOS jailbreak detection not identified"));
});

test("recognizes iOS native jailbreak calls without implying Android coverage", async () => {
  const findings = await scanFixture("void main() {}", ["android", "ios"], {
    ios: "let jailbroken = IOSSecuritySuite.amIJailbroken()"
  });
  assert.ok(findings.some(f => f.title === "Potential iOS jailbreak detection implementation"));
  assert.ok(findings.some(f => f.title === "Android root detection not identified"));
});
