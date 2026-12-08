// Every code check beyond the bot-gate audit. Reads the project once, runs nothing.
import { resolve } from 'node:path';
import { reachableText } from './files.mjs';
import { auditAi } from './checks/ai.mjs';
import { auditCommunity } from './checks/community.mjs';
import { codeFiles, HANDLER, isServerFile } from './checks/common.mjs';
import { auditHosted } from './checks/hosted.mjs';
import { auditLessons } from './checks/lessons.mjs';
import { auditMoney } from './checks/money.mjs';
import { auditPublish } from './checks/publish.mjs';

/**
 * The request handlers to check: the bot-gate audit's endpoints, plus handlers it leaves out because
 * they only read (GET routes still spend AI budget and leak records).
 */
function handlers(project, gates) {
  const units = [...gates.units];
  const covered = new Set(units.map((u) => u.file));
  const coveredPaths = new Set(units.map((u) => resolve(project.root, u.file)));
  for (const file of codeFiles(project)) {
    if (covered.has(file.name) || !isServerFile(file) || !HANDLER.test(file.text)) continue;
    const reached = /\.(?:[cm]?[jt]sx?)$/.test(file.name) ? reachableText(project.root, file.path) : { text: file.text, files: new Set([file.path]) };
    // A file that only mounts other route files (app.use(router)) would repeat their findings.
    if ([...reached.files].some((p) => p !== file.path && coveredPaths.has(p))) continue;
    units.push({ file: file.name, where: file.name, own: file.text, ...reached });
  }
  return units;
}

export function auditCode(project, gates) {
  const ctx = { units: handlers(project, gates) };
  const all = [auditMoney, auditCommunity, auditHosted, auditAi, auditPublish, auditLessons].flatMap((check) => check(project, ctx));
  const seen = new Set();
  return {
    units: ctx.units,
    findings: all.filter((f) => {
      const key = `${f.title}|${f.where}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    }),
  };
}
