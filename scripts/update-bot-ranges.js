#!/usr/bin/env node
/**
 * Download each known bot's published IP ranges into config/bots/ranges/.
 *
 *   npm run bots:update
 *
 * Reads config/bots/known-bots.json (or BOT_GATE_CONFIG_DIR). Only https URLs
 * from that file are fetched. A failed download keeps the old file, so the
 * gate keeps working with the last good copy. Restart the server, or call
 * resetBotGate(), to load new files.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const dir = process.env.BOT_GATE_CONFIG_DIR || path.resolve(__dirname, '../config/bots');
const outDir = path.join(dir, 'ranges');
const IP_OR_CIDR = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]*)(?:\/\d{1,3})?$/i;

function countCidrs(value) {
  if (typeof value === 'string') return IP_OR_CIDR.test(value.trim()) ? 1 : 0;
  if (Array.isArray(value)) return value.reduce((n, v) => n + countCidrs(v), 0);
  if (value && typeof value === 'object') return Object.values(value).reduce((n, v) => n + countCidrs(v), 0);
  return 0;
}

async function main() {
  const { bots } = JSON.parse(fs.readFileSync(path.join(dir, 'known-bots.json'), 'utf8'));
  fs.mkdirSync(outDir, { recursive: true });
  const done = new Map();
  let failed = 0;
  for (const bot of bots) {
    if (!bot.ranges || !bot.rangesUrl) continue;
    const file = path.basename(bot.ranges);
    if (done.has(file)) continue;
    done.set(file, true);
    try {
      const url = new URL(bot.rangesUrl);
      if (url.protocol !== 'https:') throw new Error('only https URLs are fetched');
      const res = await fetch(url, { headers: { accept: 'application/json' } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      const n = countCidrs(json);
      if (n === 0) throw new Error('no IP ranges found in the response');
      fs.writeFileSync(path.join(outDir, file), JSON.stringify(json, null, 2) + '\n');
      console.log(`ok    ${bot.name.padEnd(16)} ${String(n).padStart(5)} ranges -> ranges/${file}`);
    } catch (err) {
      failed++;
      console.log(`FAIL  ${bot.name.padEnd(16)} ${bot.rangesUrl}: ${err.message}`);
    }
  }
  if (failed) {
    console.log(`\n${failed} download(s) failed; any older files were kept.`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
