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

test("uses Dart AST storage-key context while detecting direct hardcoded cryptographic keys", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "vapt-crypto-test-"));
  try {
    await mkdir(path.join(root, "lib"));
    await writeFile(path.join(root, "pubspec.yaml"), "name: crypto_test\n");
    await writeFile(path.join(root, "pubspec.lock"), "packages: {}\n");
    await writeFile(path.join(root, "lib", "keys.dart"), [
      "static const String encryptionKey = 'db_encryption_key';",
      "static const String accessToken = 'accessToken';",
      "static const String refreshToken = 'refreshToken';",
      "static const String apiKey = '0123456789abcdef0123456789abcdef';",
      "final FlutterSecureStorage secureStorage = const FlutterSecureStorage();",
      "void saveTokens() {",
      "  secureStorage.write(key: accessToken, value: actualAccessToken);",
      "  secureStorage.write(key: refreshToken, value: actualRefreshToken);",
      "}",
      "final actual = Key.fromUtf8('0123456789abcdef');",
      "final other = SecretKey('fedcba9876543210');"
    ].join("\n"));

    await execFileAsync(process.execPath, [scanner, "--cli", "scan", "--project", root], { timeout: 30000 });
    const report = JSON.parse(await readFile(path.join(root, ".vapt", "reports", "latest.json"), "utf8"));
    const cryptoFindings = report.findings.filter(f => f.scanType === "scan_crypto_patterns");
    assert.ok(!report.findings.some(f => f.file === "lib/keys.dart" && [2, 3].includes(f.line)));
    assert.ok(!report.findings.some(f => f.title === "Potential hardcoded credential" && [2, 3].includes(f.line)));
    const hardcodedApiKey = report.findings.find(f => f.title === "Potential hardcoded credential" && f.line === 4);
    assert.equal(hardcodedApiKey?.severity, "HIGH");
    assert.deepEqual(cryptoFindings.map(f => f.line).sort((a, b) => a - b), [10, 11]);
    assert.ok(cryptoFindings.every(f =>
      f.title === "Potential hardcoded cryptographic key" &&
      f.severity === "CRITICAL" && f.evidence === "[REDACTED]"
    ));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
