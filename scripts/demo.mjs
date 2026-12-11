import { spawnSync } from "node:child_process";
const result = spawnSync(
  "go",
  ["run", "./cmd/pqscan", "repo", "./fixtures/go", "--format", "json"],
  { encoding: "utf8" },
);
if (result.stdout) process.stdout.write(result.stdout);
if (result.stderr) {
  const stderr =
    result.status === 1
      ? result.stderr.replace(/(?:^|\n)exit status 1\s*$/, "")
      : result.stderr;
  if (stderr) process.stderr.write(stderr);
}
if (result.error) throw result.error;
if (result.status !== 0 && result.status !== 1)
  process.exit(result.status ?? 2);
