import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";

async function isAvailable(port) {
  const server = createServer();
  try {
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
    return true;
  } catch {
    return false;
  } finally {
    server.close();
  }
}

let dashboardPort = 3000;
while (!(await isAvailable(dashboardPort))) dashboardPort += 1;
console.log(`Dashboard: http://127.0.0.1:${dashboardPort}`);
console.log("Worker API: http://127.0.0.1:8788");

const windows = process.platform === "win32";
const children = [
  spawn(
    windows ? "pnpm.cmd" : "pnpm",
    [
      "exec",
      "vite",
      "--host",
      "127.0.0.1",
      "--port",
      String(dashboardPort),
      "--strictPort",
    ],
    { stdio: "inherit", shell: windows },
  ),
  spawn(
    windows ? "pnpm.cmd" : "pnpm",
    [
      "--filter",
      "@quantum-readiness/api",
      "exec",
      "wrangler",
      "dev",
      "--local",
      "--var",
      `CORS_ORIGIN:http://127.0.0.1:${dashboardPort}`,
    ],
    { stdio: "inherit", shell: windows },
  ),
];

let stopping = false;
function stop(code = 0) {
  if (stopping) return;
  stopping = true;
  for (const child of children)
    if (child.exitCode === null) child.kill("SIGTERM");
  process.exitCode = code;
}
process.on("SIGINT", () => stop(130));
process.on("SIGTERM", () => stop(143));
for (const child of children) {
  child.on("error", (error) => {
    console.error(error.message);
    stop(1);
  });
  child.on("exit", (code) => {
    if (!stopping) stop(code ?? 1);
  });
}
