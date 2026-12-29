# Coverage

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA |
|---|---|---|---|---|---|---|
| Helper tool user agent `BountyForge/2.1` reaching a site | Web, WAF, network | S | | N | | |
| The same user agent leaving your network (NVD, Exploit-DB, Packet Storm lookups) | Proxy, network | S | | N | | |
| `hunt.py` IDOR check paths that end in the literal `id` | Web, WAF, network | S | | N | | |
| `hunt.py` active SQL injection probe `SLEEP(0)` | Web, WAF, network | S | | N | | |
| Callback catcher banner in a response | Network | | | N | | |
| Tool tree on a disk or in an archive | Disk | | | | | Y |
| Generated proof of concept (nuclei template, Metasploit module, Foundry test, script) | Disk, mail, uploads | | | | | Y |
| Requests the model writes itself with curl, ffuf or nuclei | Web, WAF | behaviors | behaviors | behaviors | | |
| Model traffic and tools the model runs | Proxy, TLS, EDR | behaviors | behaviors | behaviors | behaviors | |

S = Sigma rule, N = hunting query or Suricata rule, A = analytics rule, Y = YARA rule.

There are no KQL hunts or Sentinel analytics rules for BountyForge yet. The Sigma rules convert to KQL through `tools/convert.py`.
