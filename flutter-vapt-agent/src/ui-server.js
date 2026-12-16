import { createServer } from "node:http";
import { createReadStream } from "node:fs";
import { readFile, realpath, stat } from "node:fs/promises";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const sourceDir = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(sourceDir, "ui");
const host = "127.0.0.1";
const port = 4318;
const staticFiles = new Map([
  ["/", ["index.html", "text/html; charset=utf-8"]],
  ["/app.js", ["app.js", "text/javascript; charset=utf-8"]],
  ["/style.css", ["style.css", "text/css; charset=utf-8"]]
]);
let currentScan = null;

function sendJson(res, status, value) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(value));
}

function publicScan(scan) {
  if (!scan) return null;
  const { projectPath, status, error, summary } = scan;
  return { projectPath, status, error, summary };
}

async function validateProject(projectPath) {
  if (typeof projectPath !== "string" || !path.isAbsolute(projectPath) || projectPath.startsWith("\\\\")) {
    throw new Error("Enter an absolute path to a local Flutter project folder.");
  }
  const root = await realpath(projectPath);
  if (!(await stat(root)).isDirectory()) throw new Error("The project path is not a folder.");
  if (!(await stat(path.join(root, "pubspec.yaml"))).isFile()) {
    throw new Error("The project folder must contain pubspec.yaml.");
  }
  return root;
}

async function runScan(scan) {
  try {
    const root = await validateProject(scan.projectPath);
    scan.projectPath = root;
    const child = spawn(process.execPath, [path.join(sourceDir, "index.js"), "--cli", "scan", "--project", root, "--no-progress"], {
      cwd: root,
      windowsHide: true,
      stdio: ["ignore", "ignore", "pipe"]
    });
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", chunk => { stderr = (stderr + chunk).slice(-8192); });
    const exitCode = await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code, signal) => {
        if (signal) reject(new Error(`Scanner stopped by signal ${signal}.`));
        else resolve(code);
      });
    });
    if (exitCode !== 0) throw new Error(stderr.trim() || `Scanner exited with code ${exitCode}.`);

    const outputDir = path.join(root, "vapt-report");
    const report = JSON.parse(await readFile(path.join(outputDir, "latest.json"), "utf8"));
    const pdfName = `${path.basename(root).replace(/[^A-Za-z0-9._-]+/g, "_")}_vapt_report.pdf`;
    const pdfPath = path.join(outputDir, pdfName);
    if (!(await stat(pdfPath)).isFile()) throw new Error("The PDF report was not generated.");
    scan.pdfPath = pdfPath;
    scan.jsonPath = path.join(outputDir, "latest.json");
    scan.summary = {
      status: report.status,
      totalFindings: report.totalFindings,
      totalFalsePositives: report.totalFalsePositives,
      severitySummary: report.severitySummary,
      scanErrors: report.scanErrors
    };
    scan.status = "completed";
  } catch (error) {
    scan.status = "failed";
    scan.error = error.code === "ENOENT"
      ? "Project folder, pubspec.yaml, or generated report not found. Check the path and try again."
      : error.message;
  }
}

const server = createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'");
  if (req.headers.host !== `${host}:${port}`) return sendJson(res, 403, { error: "Invalid host." });
  try {
    const url = new URL(req.url, `http://${host}:${port}`);
    if (req.method === "GET" && staticFiles.has(url.pathname)) {
      const [filename, contentType] = staticFiles.get(url.pathname);
      const content = await readFile(path.join(publicDir, filename));
      res.writeHead(200, { "Content-Type": contentType, "Cache-Control": "no-store" });
      return res.end(content);
    }
    if (req.method === "GET" && url.pathname === "/api/status") {
      return sendJson(res, 200, { scan: publicScan(currentScan) });
    }
    if (req.method === "POST" && url.pathname === "/api/scan") {
      if (req.headers.origin !== `http://${host}:${port}` ||
          req.headers["content-type"]?.split(";")[0].trim() !== "application/json") {
        return sendJson(res, 403, { error: "Invalid request origin or content type." });
      }
      if (currentScan?.status === "running") return sendJson(res, 409, { error: "A scan is already running." });
      let body = "";
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 16384) return sendJson(res, 413, { error: "Request is too large." });
      }
      let data;
      try {
        data = JSON.parse(body);
      } catch {
        return sendJson(res, 400, { error: "Invalid JSON request." });
      }
      if (typeof data?.projectPath !== "string" || !data.projectPath.trim()) {
        return sendJson(res, 400, { error: "Enter a project folder path." });
      }
      if (currentScan?.status === "running") return sendJson(res, 409, { error: "A scan is already running." });
      currentScan = { projectPath: data.projectPath.trim(), status: "running" };
      void runScan(currentScan);
      return sendJson(res, 202, { scan: publicScan(currentScan) });
    }
    if (req.method === "GET" && (url.pathname === "/api/report/pdf" || url.pathname === "/api/report/json")) {
      if (currentScan?.status !== "completed") return sendJson(res, 404, { error: "No completed scan report is available." });
      const isPdf = url.pathname.endsWith("/pdf");
      const reportPath = isPdf ? currentScan.pdfPath : currentScan.jsonPath;
      const stream = createReadStream(reportPath);
      stream.once("open", () => {
        res.writeHead(200, {
          "Content-Type": isPdf ? "application/pdf" : "application/json; charset=utf-8",
          "Content-Disposition": `attachment; filename="${path.basename(reportPath)}"`,
          "Cache-Control": "no-store"
        });
        stream.pipe(res);
      });
      stream.once("error", error => {
        if (res.headersSent) res.destroy(error);
        else sendJson(res, 500, { error: `Unable to open report: ${error.message}` });
      });
      return;
    }
    sendJson(res, 404, { error: "Not found." });
  } catch (error) {
    console.error("UI request failed:", error);
    if (!res.headersSent) sendJson(res, 500, { error: "The UI server encountered an error." });
    else res.destroy(error);
  }
});

server.listen(port, host, () => {
  console.log(`Flutter VAPT UI: http://${host}:${port}`);
});
