#!/usr/bin/env sh
# Links the /security-spidey skill into Claude Code on macOS or Linux.
# Install Trivy, Semgrep, ZAP and Java 17+ with your package manager.
set -eu
source_dir="$(cd "$(dirname "$0")" && pwd)/skills/security-spidey"
link="$HOME/.claude/skills/security-spidey"
command -v node >/dev/null || { echo "Node.js 20 or newer is required: https://nodejs.org" >&2; exit 1; }
mkdir -p "$HOME/.claude/skills"
if [ -e "$link" ] && [ ! -L "$link" ]; then
  echo "$link already exists and is not a link made by this script. Move it first." >&2
  exit 1
fi
rm -f "$link"
ln -s "$source_dir" "$link"
echo "Linked $link -> $source_dir"
node "$source_dir/scripts/spidey.mjs" doctor || true
echo "In Claude Code, run: /security-spidey"
