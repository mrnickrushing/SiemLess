// Regenerate app icons from build/icon.svg (needs Playwright's Chromium and ImageMagick `convert`).
// Outputs are committed, so CI and contributors don't need ImageMagick.
//   build/icon.png            512px  (electron-builder, Linux)
//   build/icon.ico            16–256 (Windows installer + exe)
//   build/icons/<n>x<n>.png   Linux hicolor sizes
//   assets/icon.png, tray*.png, badge.png  runtime images bundled in the app
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = (...p) => join(root, ...p);
const master = out("build", "icon-1024.png");

// Rasterise the SVG once at 1024px with Chromium (accurate SVG rendering;
// ImageMagick builds often lack an SVG delegate). Uses a local or global Playwright.
const require = createRequire(import.meta.url);
let playwright;
try {
  playwright = require("playwright");
} catch {
  playwright = require(join(execFileSync("npm", ["root", "-g"]).toString().trim(), "playwright"));
}
const { chromium } = playwright;
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1024, height: 1024 } });
const svgText = readFileSync(out("build", "icon.svg"), "utf-8")
  .replace('width="512" height="512"', 'width="1024" height="1024"');
await page.setContent(`<html><body style="margin:0;background:transparent">${svgText}</body></html>`);
await page.locator("svg").screenshot({ path: master, omitBackground: true });
await browser.close();

function png(size, file, src = master) {
  mkdirSync(dirname(file), { recursive: true });
  execFileSync("convert", [src, "-filter", "Lanczos", "-resize", `${size}x${size}`, file]);
}

// ICO container with embedded PNG images (supported since Windows Vista).
function ico(sizes, file) {
  const images = sizes.map((s) => {
    const tmp = out("build", "icons", `${s}x${s}.png`);
    png(s, tmp);
    return { size: s, data: readFileSync(tmp) };
  });
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);
  const entries = [];
  let offset = 6 + 16 * images.length;
  for (const img of images) {
    const e = Buffer.alloc(16);
    e.writeUInt8(img.size >= 256 ? 0 : img.size, 0);
    e.writeUInt8(img.size >= 256 ? 0 : img.size, 1);
    e.writeUInt8(0, 2);
    e.writeUInt8(0, 3);
    e.writeUInt16LE(1, 4);
    e.writeUInt16LE(32, 6);
    e.writeUInt32LE(img.data.length, 8);
    e.writeUInt32LE(offset, 12);
    offset += img.data.length;
    entries.push(e);
  }
  writeFileSync(file, Buffer.concat([header, ...entries, ...images.map((i) => i.data)]));
}

png(512, out("build", "icon.png"));
for (const s of [16, 24, 32, 48, 64, 128, 256, 512]) png(s, out("build", "icons", `${s}x${s}.png`));
ico([16, 24, 32, 48, 64, 128, 256], out("build", "icon.ico"));

// Runtime images
png(256, out("assets", "icon.png"));
png(32, out("assets", "tray.png"));
// Tray variant with a red dot, and a Windows taskbar overlay badge
execFileSync("convert", [out("assets", "tray.png"), "-fill", "#ff3b3b", "-stroke", "#0f1117", "-strokewidth", "2",
  "-draw", "circle 24,8 24,1", out("assets", "tray-alert.png")]);
execFileSync("convert", ["-size", "32x32", "xc:none", "-fill", "#ff3b3b", "-stroke", "#ffffff", "-strokewidth", "3",
  "-draw", "circle 16,16 16,3", out("assets", "badge.png")]);
unlinkSync(master);
console.log("icons written");
