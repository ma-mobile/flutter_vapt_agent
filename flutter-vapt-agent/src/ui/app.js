const form = document.querySelector("#scan-form");
const projectPath = document.querySelector("#project-path");
const button = document.querySelector("#scan-button");
const status = document.querySelector("#status");
const results = document.querySelector("#results");
const summary = document.querySelector("#summary");
const severities = document.querySelector("#severities");
const scanErrors = document.querySelector("#scan-errors");
let timer;

async function request(url, options) {
  const response = await fetch(url, options);
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status}).`);
  return body;
}

function render(scan) {
  const running = scan?.status === "running";
  button.disabled = running;
  results.hidden = scan?.status !== "completed";
  if (!scan) {
    status.textContent = "Ready to scan.";
  } else if (running) {
    status.textContent = `Scanning ${scan.projectPath}...`;
  } else if (scan.status === "failed") {
    status.textContent = `Scan failed: ${scan.error}`;
  } else {
    status.textContent = `Scan ${scan.summary.status === "COMPLETED" ? "completed" : "completed with errors"}: ${scan.projectPath}`;
    summary.textContent = `Findings: ${scan.summary.totalFindings} · Separated false positives: ${scan.summary.totalFalsePositives ?? 0}`;
    const counts = scan.summary.severitySummary;
    severities.textContent = `Critical: ${counts.CRITICAL} · High: ${counts.HIGH} · Medium: ${counts.MEDIUM} · Low: ${counts.LOW} · Unknown: ${counts.UNKNOWN}`;
    scanErrors.textContent = (scan.summary.scanErrors ?? []).map(error => `${error.scanType}: ${error.error}`).join("\n");
  }
  clearTimeout(timer);
  if (running) timer = setTimeout(refresh, 1500);
}

async function refresh() {
  try {
    const result = await request("/api/status");
    render(result.scan);
  } catch (error) {
    button.disabled = true;
    status.textContent = `Unable to contact the UI server: ${error.message}`;
    timer = setTimeout(refresh, 3000);
  }
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  button.disabled = true;
  results.hidden = true;
  try {
    const result = await request("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ projectPath: projectPath.value })
    });
    render(result.scan);
  } catch (error) {
    status.textContent = `Unable to start scan: ${error.message}`;
    button.disabled = false;
  }
});

refresh();
