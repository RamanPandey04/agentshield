import { cp, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const packageDirectory = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const rootDirectory = resolve(packageDirectory, "../..");
const outputDirectory = resolve(packageDirectory, "templates");
await mkdir(outputDirectory, { recursive: true });
for (const name of ["support-bot", "coding-agent", "browser-agent", "readonly"]) {
  await cp(resolve(rootDirectory, "policies", `${name}.yaml`), resolve(outputDirectory, `${name}.yaml`));
}
