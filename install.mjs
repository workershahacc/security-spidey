#!/usr/bin/env node
// Installs /security-spidey and /spidey-review for Claude Code on Windows, macOS and Linux. Node 20+, nothing else.
//   node install.mjs              link both into ~/.claude/skills/
//   node install.mjs --tools      also download the pinned scanners (asks first; --yes to skip asking)
//   node install.mjs --uninstall  remove the link and the downloaded scanners
// Update: git pull in this folder. The link points here, so nothing else changes.
import { existsSync, lstatSync, mkdirSync, readlinkSync, rmSync, symlinkSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { assetFor, BY_HAND, installTool, PINNED, TOOLS_DIR, uninstallTools } from './skills/security-spidey/scripts/lib/tools.mjs';

const [major] = process.versions.node.split('.').map(Number);
if (major < 20) {
  console.error(`Node.js 20 or newer is needed; this is ${process.version}. https://nodejs.org`);
  process.exit(1);
}

const { values } = parseArgs({ options: { tools: { type: 'boolean' }, yes: { type: 'boolean' }, uninstall: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } });
if (values.help) {
  console.log('node install.mjs [--tools [--yes]] | --uninstall');
  process.exit(0);
}

// /security-spidey finds and fixes; /spidey-review finds and asks before changing anything.
const NAMES = ['security-spidey', 'spidey-review'];
const repo = dirname(fileURLToPath(import.meta.url));
const skills = join(process.env.CLAUDE_CONFIG_DIR || join(homedir(), '.claude'), 'skills');
const pairs = NAMES.map((name) => ({ source: join(repo, 'skills', name), link: join(skills, name) }));
const source = pairs[0].source;

/** A link this installer made: a symlink or junction. Anything else at that path is the user's and is left alone. */
const isLink = (path) => {
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
};
const exists = (path) => isLink(path) || existsSync(path);

if (values.uninstall) {
  for (const { link } of pairs) {
    if (isLink(link)) {
      rmSync(link); // removes the link only, never the folder it points to
      console.log(`Removed ${link}`);
    } else if (exists(link)) {
      console.log(`${link} is a real folder, not a link from this installer. Left it alone.`);
    }
  }
  uninstallTools();
  console.log(`Removed ${TOOLS_DIR}. Scanners you installed some other way are untouched.`);
  console.log(`To remove everything, delete this folder too: ${dirname(dirname(source))}`);
  process.exit(0);
}

mkdirSync(skills, { recursive: true });
// Check every place first, so a clash never leaves one command linked and the other not.
const taken = pairs.filter(({ link }) => exists(link) && !isLink(link));
if (taken.length) {
  for (const { link } of taken) console.error(`${link} already exists and is not a link made by this installer. Move it, then run this again.`);
  process.exit(1);
}
for (const { source: from, link } of pairs) {
  if (isLink(link)) {
    if (resolve(dirname(link), readlinkSync(link)) !== resolve(from)) console.log(`Replacing the old link (it pointed to ${readlinkSync(link)})`);
    rmSync(link);
  }
  symlinkSync(from, link, process.platform === 'win32' ? 'junction' : 'dir');
  console.log(`Linked ${link} -> ${from}`);
}

if (values.tools) {
  const downloads = Object.keys(PINNED).map((tool) => ({ tool, asset: assetFor(tool) }));
  console.log('\nThese pinned releases will be downloaded from GitHub and checked against their SHA-256 before use:');
  for (const { tool, asset } of downloads) console.log(`  ${tool} ${PINNED[tool].tag}  ${asset.url}`);
  let go = values.yes;
  if (!go) {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    go = /^y(es)?$/i.test((await rl.question('Download them now? [y/N] ')).trim());
    rl.close();
  }
  if (go) {
    for (const { tool } of downloads) await installTool(tool);
  } else {
    console.log('Nothing downloaded. Run `node install.mjs --tools` again whenever you like.');
  }
  console.log('\nThese need installing by hand if you want them:');
  for (const [name, how] of Object.entries(BY_HAND)) console.log(`  ${name}: ${how}`);
}

console.log('');
spawnSync(process.execPath, [join(source, 'scripts', 'spidey.mjs'), 'doctor'], { stdio: 'inherit' });
console.log('\nIn Claude Code, run /security-spidey to find and fix, or /spidey-review to find and be asked before anything changes.');
