# Sites on a server you rent or manage

On a VPS or your own machine you own everything the host would otherwise handle: the operating system, SSH, the firewall, TLS, backups and updates. This kind gets a guide and a trace; few of these steps can be checked from the code.

## Checked automatically

- Dependencies and container images (Trivy), Dockerfile and compose settings (Trivy's config checks).
- The live site's headers, HTTPS redirect and exposed files, like any other site.

## Check on the server (By hand)

Run these yourself on the server, or ask the user to. Do not run them through this skill: they need root or open a network connection to the server.

1. **SSH.** Key sign-in only (`PasswordAuthentication no`), no root sign-in, and current algorithms. `ssh-audit your-server` (MIT, runs from your laptop) grades the server's SSH settings.
2. **Open ports.** Only the ports you serve (usually 22, 80, 443). Databases, Redis and admin panels listen on localhost or a private network, never on the internet. Check with `ss -tlnp` on the server.
3. **Updates.** Automatic security updates on (`unattended-upgrades` on Debian and Ubuntu, `dnf-automatic` on Fedora and RHEL).
4. **A system audit.** `lynis audit system` (GPL-3.0; clone from github.com/CISOfy/lynis or install the distribution package) lists hardening suggestions. Read its findings; do not apply them all blindly.
5. **TLS.** `testssl.sh your-domain` (GPL-2.0) checks the certificate and protocols. Mozilla's generator, <https://ssl-config.mozilla.org/>, gives a current configuration for nginx, Apache, Caddy and others (its repository is archived, so check the date on the page).
6. **Backups.** Automatic, kept off the server, and restored at least once.
7. **Docker.** Containers not run as root where avoidable, no `--privileged`, ports bound to `127.0.0.1` unless they must be public.

## Blocking abuse

Pick one front door:

- **CrowdSec** reads your logs, shares a community blocklist, and blocks once you add a bouncer. Starting config: `server/crowdsec/`.
- **OWASP Core Rule Set** in front of the app blocks common attacks. Starting config: `server/crs/` (it starts in detection mode).
- **SafeLine**, a self-hosted firewall with a bot challenge: follow its own install guide, and read any install script before running it.

These configs have not been run by this project; try them on a test machine first. See `server/README.md`.

None of these replace a server-side bot check, a login, or limits in the app itself.
