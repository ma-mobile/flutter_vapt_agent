import path from "node:path";
import { createHash } from "node:crypto";

const FLUTTER_FP_REFERENCE = "https://docs.flutter.dev/reference/security-false-positives";

// Always forward slashes so fingerprints, baselines and triage match between Windows dev machines and Linux CI agents.
function toPosix(p) {
  return p.split(path.sep).join("/");
}

function shortHash(text) {
  return createHash("sha256")
    .update(String(text).replace(/\s+/g, " ").trim())
    .digest("hex")
    .slice(0, 12);
}

export { FLUTTER_FP_REFERENCE, shortHash, toPosix };
