// Optional scanners that ship as one binary: pinned releases, downloaded only from the project's own
// GitHub release and checked against the SHA-256 GitHub publishes for that file before use.
// Nothing here runs unless the user asks for it (`spidey.mjs install <tool>` or `install.mjs --tools`).
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

const LOCAL = process.env.LOCALAPPDATA || join(homedir(), '.local', 'share');
export const DATA_DIR = join(LOCAL, 'security-spidey');
export const TOOLS_DIR = join(DATA_DIR, 'tools');

// Update a version only together with every hash below, read from `gh api repos/<repo>/releases/tags/<tag>`.
// Trivy 0.69.4 was a malicious release (GHSA-69fq-xp46-6x23): never follow "latest".
export const PINNED = {
  trivy: {
    repo: 'aquasecurity/trivy',
    tag: 'v0.77.0',
    binary: 'trivy',
    assets: {
      'win32-x64': ['trivy_0.77.0_windows-64bit.zip', 'a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb'],
      'darwin-x64': ['trivy_0.77.0_macOS-64bit.tar.gz', '80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7'],
      'darwin-arm64': ['trivy_0.77.0_macOS-ARM64.tar.gz', '83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5'],
      'linux-x64': ['trivy_0.77.0_Linux-64bit.tar.gz', 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6'],
      'linux-arm64': ['trivy_0.77.0_Linux-ARM64.tar.gz', 'fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595'],
    },
  },
  betterleaks: {
    repo: 'betterleaks/betterleaks',
    tag: 'v1.10.1',
    binary: 'betterleaks',
    assets: {
      'win32-x64': ['betterleaks_1.10.1_windows_x64.zip', '53d4b37635a999992fb8e1d79f8215279315cbb3b4139314289b69407e79143d'],
      'win32-arm64': ['betterleaks_1.10.1_windows_arm64.zip', 'f93d26dfc7b939f967c74e3f908b44faec1b1cb6ffb29c75c0a1d7e713ab8f70'],
      'darwin-x64': ['betterleaks_1.10.1_darwin_x64.tar.gz', '1ae2e3885d161918d8ad2e911e205e73f0d9ffba52c85b38126586c52d355ef4'],
      'darwin-arm64': ['betterleaks_1.10.1_darwin_arm64.tar.gz', 'ca91eb3b006f15478411f235b5e2712fb15cea74f6701ebadc2364efe0af1403'],
      'linux-x64': ['betterleaks_1.10.1_linux_x64.tar.gz', 'c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e'],
      'linux-arm64': ['betterleaks_1.10.1_linux_arm64.tar.gz', '62a63199f9f61a6b5e5a6f58f048493db20fbc8c770014f4d903a4d97886e1bf'],
    },
  },
  zizmor: {
    repo: 'zizmorcore/zizmor',
    tag: 'v1.33.1',
    binary: 'zizmor',
    assets: {
      'win32-x64': ['zizmor-x86_64-pc-windows-msvc.zip', 'f02ebeedf651da468b4de19d31f0609050af74e11be41dc46d82e355cf44f68b'],
      'darwin-x64': ['zizmor-x86_64-apple-darwin.tar.gz', '8b609d38243c6dd6ddd29bf93d02d886eb507383fe4735b1cde73e66e4de4f29'],
      'darwin-arm64': ['zizmor-aarch64-apple-darwin.tar.gz', '68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011'],
      'linux-x64': ['zizmor-x86_64-unknown-linux-gnu.tar.gz', '3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43'],
      'linux-arm64': ['zizmor-aarch64-unknown-linux-gnu.tar.gz', 'aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35'],
    },
  },
};

// Installed by hand, from the projects' own instructions, at these versions.
export const BY_HAND = {
  semgrep: 'Semgrep 1.188.0 needs Python: python -m venv <dir>, then <dir> pip install semgrep==1.188.0 (Windows support is labelled beta by Semgrep).',
  zap: 'ZAP 2.17.1 from https://www.zaproxy.org/download/ (needs Java 17 or newer).',
  java: 'A Java 17+ runtime, e.g. Eclipse Temurin 21 from https://adoptium.net/.',
};

const exe = (name, platform = process.platform) => (platform === 'win32' ? `${name}.exe` : name);
const platformKey = (platform = process.platform, arch = process.arch) => `${platform}-${arch}`;

export const installedPath = (tool, dir = TOOLS_DIR, platform = process.platform) => {
  const pin = PINNED[tool];
  return join(dir, `${tool}-${pin.tag}`, exe(pin.binary, platform));
};

export function assetFor(tool, platform = process.platform, arch = process.arch) {
  const pin = PINNED[tool];
  if (!pin) throw new Error(`Unknown tool: ${tool}. Pinned tools: ${Object.keys(PINNED).join(', ')}`);
  const asset = pin.assets[platformKey(platform, arch)];
  if (!asset) throw new Error(`${tool} ${pin.tag} has no official build for ${platformKey(platform, arch)}.`);
  const [name, sha256] = asset;
  return { name, sha256, url: `https://github.com/${pin.repo}/releases/download/${pin.tag}/${name}` };
}

/** The system tar: Windows 10+ ships bsdtar, which reads zip. Git Bash's GNU tar does not, and reads C: as a host. */
function tarCommand() {
  if (process.platform !== 'win32') return 'tar';
  return join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe');
}

function findFile(dir, name) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isFile() && entry.name === name) return path;
    if (entry.isDirectory()) {
      const found = findFile(path, name);
      if (found) return found;
    }
  }
  return null;
}

/**
 * Downloads one pinned release file, refuses it unless its SHA-256 matches, unpacks it and keeps only
 * the binary. Returns the binary's path. fetchImpl is replaceable for tests.
 */
export async function installTool(tool, { fetchImpl = fetch, log = console.log, dir = TOOLS_DIR } = {}) {
  const asset = assetFor(tool);
  const target = installedPath(tool, dir);
  if (existsSync(target)) return target;

  log(`Downloading ${asset.url}`);
  const response = await fetchImpl(asset.url, { redirect: 'follow', signal: AbortSignal.timeout(10 * 60_000) });
  if (!response.ok) throw new Error(`${asset.url} answered ${response.status}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  const actual = createHash('sha256').update(bytes).digest('hex');
  if (actual !== asset.sha256) throw new Error(`Refused ${asset.name}: its SHA-256 is ${actual}, the pinned one is ${asset.sha256}. Nothing was installed.`);

  const work = join(tmpdir(), `spidey-install-${tool}-${process.pid}-${Date.now()}`);
  mkdirSync(work, { recursive: true });
  try {
    const archive = join(work, asset.name);
    writeFileSync(archive, bytes);
    const unpacked = join(work, 'out');
    mkdirSync(unpacked);
    const out = spawnSync(tarCommand(), [asset.name.endsWith('.zip') ? '-xf' : '-xzf', archive, '-C', unpacked], { encoding: 'utf8' });
    if (out.status !== 0) throw new Error(`Could not unpack ${asset.name}: ${out.error?.message ?? out.stderr}`);
    const binary = findFile(unpacked, exe(PINNED[tool].binary));
    if (!binary) throw new Error(`${asset.name} has no ${exe(PINNED[tool].binary)} in it.`);
    mkdirSync(join(target, '..'), { recursive: true });
    copyFileSync(binary, target);
    if (process.platform !== 'win32') chmodSync(target, 0o755);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  log(`Installed ${tool} ${PINNED[tool].tag} at ${target}`);
  return target;
}

/** Removes only what installTool put there. */
export function uninstallTools() {
  if (existsSync(TOOLS_DIR) && statSync(TOOLS_DIR).isDirectory()) rmSync(TOOLS_DIR, { recursive: true, force: true });
}
