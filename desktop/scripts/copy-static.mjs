// Copy non-TypeScript files into dist/ after `tsc`.
import { cpSync, mkdirSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "dist");

mkdirSync(join(dist, "renderer"), { recursive: true });
for (const f of readdirSync(join(root, "src", "renderer"))) {
  if (f.endsWith(".html") || f.endsWith(".css")) {
    cpSync(join(root, "src", "renderer", f), join(dist, "renderer", f));
  }
}
cpSync(join(root, "assets"), join(dist, "assets"), { recursive: true });
console.log("static files copied");
