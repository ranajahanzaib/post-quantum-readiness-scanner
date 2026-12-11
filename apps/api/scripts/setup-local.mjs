import { randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";

const path = new URL("../.dev.vars", import.meta.url);
if (!existsSync(path)) {
  writeFileSync(
    path,
    `API_BEARER_TOKEN=${randomBytes(32).toString("base64url")}\n`,
    { mode: 0o600 },
  );
  process.stdout.write(
    "Created apps/api/.dev.vars with a unique local API token.\n",
  );
} else {
  process.stdout.write("Kept existing apps/api/.dev.vars.\n");
}
