// What gets published by accident: secrets and backups in the public folder, a repository root served
// as the site, and source maps switched on for production builds.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { at, finding } from './common.mjs';

const PUBLIC_DIRS = /^(?:public|static|www|site|_site|htdocs|web)\//;
const SECRET_FILE = /(?:^|\/)(?:\.env(?:\.[\w-]+)?|\.npmrc|\.pypirc|id_rsa|id_ed25519|[\w.-]+\.pem|[\w.-]+\.key|[\w.-]+\.p12|credentials(?:\.json)?|service[-_]?account[\w.-]*\.json|firebase[-_]adminsdk[\w.-]*\.json|[\w.-]+\.sqlite3?|[\w.-]+\.db|wp-config\.php)$/i;
const LEAKY_FILE = /(?:^|\/)(?:[\w.-]+\.(?:sql|bak|old|orig|swp|backup|dump|tar|tgz|gz|zip|7z|rar)|\.DS_Store|[\w.-]+\.(?:js|css)\.map)$/i;
const EXAMPLE = /\.(?:example|sample|template)$|\.env\.(?:example|sample|template)$/;

export function auditPublish(project) {
  const findings = [];
  const add = (f) => findings.push(finding(f));

  // A static site with no build step serves the repository root itself.
  const pkg = project.files.find((f) => f.name === 'package.json');
  const builds = pkg && /"build"\s*:/.test(pkg.text);
  const rootSite = !builds && project.files.some((f) => f.name === 'index.html');
  const servedRoot = rootSite ? 'the repository root' : null;

  // Git-connected hosts publish what is committed; a direct upload of the folder publishes everything.
  const ignore = (project.files.find((f) => f.name === '.gitignore')?.text ?? '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('!'))
    .map((l) => new RegExp(`(?:^|/)${l.replace(/^\//, '').replace(/\/$/, '').replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '.')}(?:$|/)`));
  const ignored = (name) => ignore.some((re) => re.test(name));

  const served = project.files.filter((f) => (PUBLIC_DIRS.test(f.name) || servedRoot) && !EXAMPLE.test(f.name));
  for (const file of served) {
    const secret = SECRET_FILE.test(file.name);
    if (!secret && !LEAKY_FILE.test(file.name)) continue;
    const onlyIfUploaded = ignored(file.name);
    add({
      severity: secret ? (onlyIfUploaded ? 'high' : 'critical') : /\.map$/.test(file.name) ? 'low' : onlyIfUploaded ? 'medium' : 'high',
      title: secret ? 'Secret file in the folder your site publishes' : /\.map$/.test(file.name) ? 'Source map in the folder your site publishes' : 'Backup or database file in the folder your site publishes',
      where: file.name,
      impact: secret ? 'Anyone can download it from your site and use the keys or data in it.' : /\.map$/.test(file.name) ? 'Your original source code, with comments, is downloadable.' : 'Anyone who guesses the name can download it: database dumps and archives often hold user data and keys.',
      detail: [servedRoot && !PUBLIC_DIRS.test(file.name) && 'There is no build step, so the whole repository root is what the host serves.', onlyIfUploaded && 'Git ignores it, so a host that deploys from git leaves it out; uploading the folder directly (for example wrangler pages deploy .) would publish it.'].filter(Boolean).join(' ') || undefined,
      fix: secret ? 'Move it out of the published folder, add it to .gitignore, and replace (rotate) every key in it.' : 'Move it out of the published folder (or exclude it from the upload).',
      verify: 'After deploying, request the file\'s address on your site: it must answer 404.',
      sheet: 'secrets',
      confidence: 'seen',
    });
  }
  if (servedRoot && existsSync(join(project.root, '.git'))) {
    add({ severity: 'info', title: 'The repository root is the website', where: 'index.html', impact: 'Every file you commit beside index.html is public, including notes, SQL and config.', fix: 'Put the site in its own folder (public/ or site/) and point the host at it.', sheet: 'secrets', confidence: 'seen' });
  }

  for (const file of project.files) {
    if (!file.text || !/(?:^|\/)(?:next\.config|vite\.config|webpack\.config|webpack\.prod|angular|nuxt\.config|astro\.config|svelte\.config|vue\.config)\.[\w.]+$|(?:^|\/)\.env(?:\.production)?$/.test(file.name)) continue;
    const on = file.text.match(/productionBrowserSourceMaps\s*:\s*true|\bsourcemap\s*:\s*(?:true|['"](?:inline|hidden)?['"])|devtool\s*:\s*['"](?:source-map|eval-source-map|inline-source-map)['"]|GENERATE_SOURCEMAP\s*=\s*true|productionSourceMap\s*:\s*true|"sourceMap"\s*:\s*true/);
    if (on && !/['"]hidden['"]/.test(on[0])) {
      add({ severity: 'low', title: 'Source maps published with the production build', where: at(file, file.text, on.index), impact: 'Your original source code is downloadable next to the site, which makes hunting for holes easier.', fix: "Turn source maps off for production, or use 'hidden' maps uploaded only to your error tracker.", sheet: 'secrets' });
    }
  }
  return findings;
}
