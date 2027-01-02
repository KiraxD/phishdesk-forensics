#!/usr/bin/env node
// Draw every icon from public/brand.js. Needs playwright-core and a Chrome:
//   CHROME=/usr/bin/google-chrome node brand/make-icons.mjs
import fs from "node:fs";
import { createRequire } from "node:module";
import { mark, tile, VIOLET } from "../public/brand.js";

const require = createRequire(`${process.cwd()}/`);
const { chromium } = require("playwright-core");
const root = new URL("..", import.meta.url).pathname;
const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
const page = await browser.newPage();

async function shot(html, w, h, out) {
  await page.setViewportSize({ width: w, height: h });
  await page.setContent(`<style>html,body{margin:0;background:transparent}svg{display:block}</style>${html}`);
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: root + out, omitBackground: true });
}
const icon = (size, out, scale = 1, rx = 15) => shot(tile(scale, rx).replace("<svg", `<svg width="${size}" height="${size}"`), size, size, out);

fs.writeFileSync(`${root}public/icons/favicon.svg`, tile() + "\n");
fs.writeFileSync(`${root}brand/mark.svg`, mark(`xmlns="http://www.w3.org/2000/svg" color="${VIOLET}"`) + "\n");
await icon(192, "public/icons/icon-192.png");
await icon(512, "public/icons/icon-512.png");
await icon(512, "public/icons/maskable-512.png", 0.72, 0);
await icon(180, "public/icons/icon-180.png", 0.86, 0);
for (const s of [16, 32, 48, 128, 192, 512]) await icon(s, `extension/icons/icon-${s}.png`, s < 48 ? 1.08 : 1);

const b64 = fs.readFileSync(`${root}public/fonts/anek-latin.woff2`).toString("base64");
const face = `<style>@font-face{font-family:Anek;src:url(data:font/woff2;base64,${b64});font-weight:100 800;font-stretch:75% 125%}*{font-family:Anek}</style>`;
const logo = (h, ink, violet) => `<div style="display:flex;align-items:center;gap:${h * 0.28}px;color:${violet}">${mark(`height="${h}"`)}<b style="font-size:${h * 0.82}px;font-weight:700;font-stretch:92%;letter-spacing:-.01em;line-height:1;padding-top:${h * 0.1}px;color:${ink}">PhishDesk</b></div>`;
await shot(`${face}<div style="width:1200px;height:630px;box-sizing:border-box;padding:70px 80px;background:#dfe9f3;color:#1b1440;position:relative">${logo(74, "#1b1440", VIOLET)}
  <div style="font-size:124px;font-weight:750;font-stretch:84%;line-height:.96;letter-spacing:-.015em;margin-top:84px;width:640px">Is this message a scam?</div>
  <div style="position:absolute;right:80px;bottom:120px;color:#b0182c;transform:rotate(-6deg);border:12px solid;border-radius:26px;padding:26px 40px 14px;font-size:118px;font-weight:800;font-stretch:78%;line-height:.92;box-shadow:inset 0 0 0 7px #dfe9f3,inset 0 0 0 10px #b0182c">Likely<br>scam</div></div>`, 1200, 630, "public/icons/social.png");
await shot(`${face}<div style="padding:24px 28px;display:inline-block;background:#fff;border-radius:24px">${logo(96, "#1b1440", VIOLET)}</div>`, 490, 146, "brand/logo.png");
await browser.close();
