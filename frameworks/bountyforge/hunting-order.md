# BountyForge hunting order

Run these in order. Each says what data it needs and what a hit means. Every string is from the public code, not from a captured run. Baseline on your own data before alerting.

1. **User agent in web server logs** (Sigma [`web_bountyforge_user_agent.yml`](sigma/web/web_bountyforge_user_agent.yml), Suricata 3817381). Needs web server, WAF or load balancer logs with the user agent. `BountyForge/2.1` on `GET /` or `/changelog` means someone pointed the patch-gap or threat-intel tool at the site. It is the cheapest search and the most exact.
2. **`hunt.py` probes** (Sigma [`web_bountyforge_hunt_probes.yml`](sigma/web/web_bountyforge_hunt_probes.yml), Suricata 3817382 to 3817384). Needs the request path and query. Look for paths that end `/api/v1/users/id` or `/api/v1/orders/id` and for the query `id=1'%20AND%20SLEEP(0)--`. First check that your application has no real path of that name. A `PUT` and a `DELETE` on `/api/v1/users/id` from one client within seconds is the IDOR check.
3. **The same client's other requests.** `hunt.py` rotates its user agent, so group by source address, not by user agent. The IDOR check also asks for `/api/v1/users/me`, `/api/v1/admin/users`, `/api/v1/admin/stats` and `POST /api/v1/admin/impersonate` in the same run.
4. **Your own network** (Sigma [`proxy_bountyforge_user_agent.yml`](sigma/proxy/proxy_bountyforge_user_agent.yml)). Needs proxy logs. `BountyForge/2.1` to NVD, Exploit-DB or Packet Storm from one of your hosts means the tool runs inside your network. Find out who runs it.
5. **Callback server** (Suricata 3817385). A response body that starts `BountyForge Callback Server v` marks an operator's catcher, on port 8080 by default. One of your servers that calls it was made to call out by a test.
6. **Files** (YARA [`bountyforge.yar`](yara/bountyforge.yar)). Sweep disks, uploads and report attachments. `BountyForge_Generated_PoC` finds a proof of concept the tool wrote, for example in a bug report you received.

A match means BountyForge, not an attacker. It is published for bug bounty work. Check who ran it and whether the target was in scope.
