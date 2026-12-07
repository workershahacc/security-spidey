// Walking a project's source, and following an endpoint into the helpers it actually calls.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

export const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt', '.astro', '.svelte-kit', '.vercel', '.wrangler', '.open-next',
  'coverage', 'vendor', '__pycache__', '.venv', 'venv', 'target', '.agents', '.claude', '.security-spidey',
]);
const MAX_BYTES = 1_000_000;

/** Every file under root, skipping dependency and build folders. Symlinks are not followed. */
export function* walk(root, dir = root) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(root, path);
    } else if (entry.isFile()) {
      yield path;
    }
  }
}

export function readText(path) {
  try {
    return statSync(path).size > MAX_BYTES ? '' : readFileSync(path, 'utf8').replace(/\r\n/g, '\n');
  } catch {
    return '';
  }
}

export const rel = (root, path) => relative(root, path).replaceAll('\\', '/');

const EXTENSIONS = ['', '.js', '.ts', '.tsx', '.jsx', '.mjs', '.cjs', '/index.js', '/index.ts', '/index.tsx'];

function resolveImport(root, from, spec) {
  let bases;
  if (spec.startsWith('.')) bases = [resolve(dirname(from), spec)];
  else if (spec.startsWith('@/') || spec.startsWith('~/')) bases = [join(root, 'src', spec.slice(2)), join(root, spec.slice(2))];
  else return null; // a package, not this project's code
  for (const base of bases) {
    // TypeScript imports './x.js' for a file that is x.ts.
    for (const candidate of [base, base.replace(/\.[cm]?js$/, '')]) {
      for (const ext of EXTENSIONS) {
        const path = candidate + ext;
        if (existsSync(path) && statSync(path).isFile()) return path;
      }
    }
  }
  return null;
}

/** local name -> { spec, name }. name is '*' when the whole module comes in. */
function importsOf(text) {
  const found = new Map();
  for (const [, clause, spec] of text.matchAll(/^import\s+([^'";]+?)\s+from\s+['"]([^'"]+)['"]/gm)) {
    const named = clause.match(/\{([^}]*)\}/);
    if (named) {
      for (const part of named[1].split(',')) {
        const [name, alias] = part.trim().replace(/^type\s+/, '').split(/\s+as\s+/);
        if (name) found.set(alias ?? name, { spec, name });
      }
    }
    const namespace = clause.match(/\*\s+as\s+([\w$]+)/);
    if (namespace) found.set(namespace[1], { spec, name: '*' });
    const fallback = clause.replace(/\{[^}]*\}/, '').replace(/\*\s+as\s+[\w$]+/, '').match(/^\s*([\w$]+)/);
    if (fallback && fallback[1] !== 'type') found.set(fallback[1], { spec, name: '*' });
  }
  return found;
}

/**
 * Top-level declarations by name. A declaration runs from its first line to the next line that
 * starts one at column 0, which holds for conventionally formatted code.
 */
function declarationsOf(text) {
  const starts = [...text.matchAll(/^(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?|const|let|var|class)\s+([\w$]+)/gm)];
  const found = new Map();
  starts.forEach((match, i) => found.set(match[1], text.slice(match.index, starts[i + 1]?.index ?? text.length)));
  return found;
}

/**
 * The text an endpoint can run: its own file, plus the top-level declarations it reaches by name,
 * here and in this project's imported modules. Looking only at reached declarations keeps a shared
 * helper module from lending its login check to an endpoint that never calls it.
 * files: every file it reached. entry: start from one declaration instead of the whole file.
 */
export function reachableText(root, file, entry) {
  const modules = new Map();
  const load = (path) => {
    if (!modules.has(path)) {
      const text = readText(path);
      modules.set(path, { text, imports: importsOf(text), declarations: declarationsOf(text) });
    }
    return modules.get(path);
  };
  const seen = new Set();
  const parts = [];
  const queue = [{ path: file, body: entry ? (load(file).declarations.get(entry) ?? '') : load(file).text }];
  while (queue.length) {
    const { path, body } = queue.pop();
    parts.push(body);
    const module = load(path);
    for (const [name] of body.matchAll(/(?<![\w$])[A-Za-z_$][\w$]*/g)) {
      const imported = module.imports.get(name);
      const target = imported ? resolveImport(root, path, imported.spec) : path;
      if (!target) continue;
      const wanted = imported ? imported.name : name;
      const key = `${target}#${wanted}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const next = wanted === '*' ? load(target).text : load(target).declarations.get(wanted);
      if (next) queue.push({ path: target, body: next });
    }
  }
  return { text: parts.join('\n'), files: new Set(modules.keys()) };
}
