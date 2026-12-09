import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, "..");
const distDir = join(rootDir, "dist");

function buildTarget(target, manifestName) {
  const outDir = join(distDir, target);
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  cpSync(join(rootDir, "src"), join(outDir, "src"), { recursive: true });

  const manifestRaw = readFileSync(join(rootDir, "manifests", manifestName), "utf-8");
  const manifest = JSON.parse(manifestRaw);
  writeFileSync(join(outDir, "manifest.json"), JSON.stringify(manifest, null, 2));
  return outDir;
}

const chromiumOut = buildTarget("chromium", "manifest.chromium.json");
const firefoxOut = buildTarget("firefox", "manifest.firefox.json");
console.log(`Built extension targets:\n- ${chromiumOut}\n- ${firefoxOut}`);
