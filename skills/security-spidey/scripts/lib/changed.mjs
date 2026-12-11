// --changed <base>: report only findings in files a change touches, for pull-request checks.
// git is run so that nothing in the scanned repository's own config can run a command: no fsmonitor,
// no hooks, no external diff, no textconv, and every clean/smudge filter its attributes name is blanked.
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { SKIP_DIRS } from './files.mjs';

const SAFE_REF = /^(?!-)[\w./@{}~^-]+$/;

function attributeFiles(root) {
  const found = [join(root, '.git', 'info', 'attributes')];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory() && !SKIP_DIRS.has(entry.name) && entry.name !== '.git') walk(join(dir, entry.name));
      else if (entry.name === '.gitattributes') found.push(join(dir, entry.name));
    }
  };
  walk(root);
  return found.filter((f) => existsSync(f));
}

/** -c options that switch off every way this repository's config could run a command during a diff. */
export function safeGitOptions(root) {
  const filters = new Set();
  for (const file of attributeFiles(root)) for (const m of readFileSync(file, 'utf8').matchAll(/\bfilter=([^\s]+)/g)) filters.add(m[1]);
  return [
    '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=', '-c', 'diff.external=', '-c', 'core.pager=cat',
    ...[...filters].flatMap((f) => ['-c', `filter.${f}.clean=`, '-c', `filter.${f}.smudge=`, '-c', `filter.${f}.process=`, '-c', `filter.${f}.required=false`]),
  ];
}

const git = (root, args) => {
  const out = spawnSync('git', [...safeGitOptions(root), ...args], { cwd: root, encoding: 'utf8', env: { ...process.env, GIT_EXTERNAL_DIFF: '', GIT_ATTR_NOSYSTEM: '1' } });
  if (out.status !== 0) throw new Error(`git ${args[0]} failed in ${root}: ${(out.stderr || out.error?.message || '').trim()}`);
  return out.stdout;
};
const paths = (stdout) => stdout.split('\0').filter(Boolean);

/** Files changed since `base`: committed, staged, unstaged and new. Paths relative to root, with / separators. */
export function changedFiles(root, base) {
  if (!SAFE_REF.test(base)) throw new Error(`Not a usable git ref: ${base}`);
  // --relative: paths come back relative to root, limited to root. Rebuilding them from
  // --show-toplevel broke when root is reached through a symlink or a short name, as git reports the
  // real path, and every edited file then looked as if it were outside the project.
  const files = [
    ...paths(git(root, ['diff', '--name-only', '-z', '--relative', '--no-ext-diff', '--no-textconv', base, '--'])).map((p) => p.replaceAll('\\', '/')),
    ...paths(git(root, ['ls-files', '-z', '--others', '--exclude-standard'])).map((p) => p.replaceAll('\\', '/')),
  ];
  return new Set(files.filter((p) => !p.startsWith('..')));
}

/** The file part of a finding's `where`, or several for a list ("a.js (x), b.yml (y)"). */
export const filesOf = (where) => String(where).split(/,\s+/).map((part) => part.replace(/\s+[(→].*$/, '').replace(/#.*$/, '').replace(/:(\d+|\s.*)$/, '').trim());

/**
 * What to keep: findings in a changed file, or in a request handler that reaches one (a changed
 * helper can open a hole in every route that imports it).
 */
export function scopeFilter(root, changed, units = []) {
  const keep = new Set(changed);
  for (const unit of units) {
    const reached = [...(unit.files ?? [])].map((f) => relative(root, f).replaceAll('\\', '/'));
    if (reached.some((f) => changed.has(f))) keep.add(unit.file);
  }
  return (finding) => filesOf(finding.where).some((f) => keep.has(f));
}
