# Credits

security-spidey stands on these projects. Their authors did the hard part.

None of their source code or documentation is copied into this repository. The scanners are installed from their official releases and run unmodified; the documents are linked.

| Project | By | License | How it is used here |
| --- | --- | --- | --- |
| [Trivy](https://github.com/aquasecurity/trivy) | Aqua Security | Apache-2.0 | Run to scan dependencies, secrets and configuration |
| [Semgrep](https://github.com/semgrep/semgrep) | Semgrep, Inc. | LGPL-2.1 (engine) | Run with the `p/default` registry rules, which are downloaded at run time under [Semgrep's rules license](https://semgrep.dev/legal/rules-license/) |
| [ZAP](https://github.com/zaproxy/zaproxy) | ZAP team, Checkmarx | Apache-2.0 | Run to scan a live site |
| [Helmet](https://github.com/helmetjs/helmet) | Evan Hahn, Adam Baldwin and contributors | MIT | Its default header set is what the header check compares against; recommended for Express apps |
| [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries) | OWASP Foundation and contributors | CC BY-SA 4.0 | Linked from every finding |
| [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) | CRS project, OWASP | Apache-2.0 | Referenced by the server config in `server/crs` |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | CrowdSec | MIT | Referenced by the server config in `server/crowdsec` |
| [SafeLine](https://github.com/chaitin/SafeLine) | Chaitin | GPL-3.0 | Recommended as a self-hosted firewall; linked only |

Names and trademarks belong to their owners. This project is not affiliated with or endorsed by any of them.
