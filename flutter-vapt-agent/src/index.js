import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { server, validateProjectPath, textResponse, errorResponse, runAllScans } from "./scanners.js";
import { registerGovernanceTools, runCli } from "./governance.js";

const governanceDeps = { runAllScans, validateProjectPath, textResponse, errorResponse };
registerGovernanceTools(server, governanceDeps);

// node index.js --cli gate ...  runs in CI; otherwise start the MCP server on stdio.
if (process.argv.includes("--cli")) {
  try {
    await runCli(process.argv.slice(2).filter(arg => arg !== "--cli"), governanceDeps);
  } catch (error) {
    console.error(`VAPT agent failed: ${error.message}`);
    process.exitCode = 2;
  }
} else {
  await serveStdio(() => server);
}