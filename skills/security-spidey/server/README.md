# For servers you run yourself

These three projects sit in front of, or beside, a web server on a machine you control. They do not apply to Cloudflare Pages, Workers or Vercel.

**These configs are starting points and have not been run by this project.** Try them on a test machine first.

| Folder or link | Project | What it does |
| --- | --- | --- |
| `crs/` | [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) | A reverse proxy that blocks common attacks (injection, XSS, scanner traffic). Starts in detection mode. |
| `crowdsec/` | [CrowdSec](https://github.com/crowdsecurity/crowdsec) | Reads your logs, spots abusive addresses and shares a blocklist. **Detects only** until you add a [bouncer](https://docs.crowdsec.net/u/bouncers/intro) to block them. |
| link | [SafeLine](https://github.com/chaitin/SafeLine) | A self-hosted web application firewall with its own bot challenge. Follow the install steps in its repository; read any install script before running it. |

Pick one front door. Running SafeLine and the CRS proxy in front of the same app gives two sets of false positives to tune.
