# MCP Security Scanner Demo (Juice Shop)

This runbook is for a 20-minute live demo showing how an agent + local MCP server can help with web pentest reconnaissance and guided validation.

## 1) Local setup

1. Start Juice Shop:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

2. Build this MCP server:

```bash
npm run build
```

3. Verify the MCP entrypoint exists:

```bash
node dist/index.js
```

Note: Step 3 is only to verify startup output. In normal use, run this through your MCP client configuration.

## 2) MCP tools available

- browser_navigate
- browser_get_content
- browser_fill_and_submit
- browser_screenshot
- browser_get_network_log
- browser_discover_routes
- sql_scan
- xss_scan
- misconfig_scan
- access_control_scan
- client_storage_scan
- browser_close

## 3) Suggested MCP client command

Use this server command in your MCP client registration:

```bash
node c:/Repos/mcp-security-scanner/dist/index.js
```

## 4) 20-minute live flow

## 0:00 - 2:00: Context

Goal statement:

- "We are not running destructive attacks. This is guided recon and safe validation in a local lab."

## 2:00 - 6:00: Recon pass

Agent prompt:

```text
Use browser_navigate to open http://localhost:3000, then run browser_get_content.
Summarize attack surface: forms, input fields, URL params, and visible error signals.
```

Expected value:

- Fast structure extraction without manually inspecting DOM.
- Note: On Juice Shop landing route (`#/`), getting 0 forms is common. This is expected and means you should continue recon across feature routes.

## 6:00 - 9:00: Recon expansion pass (SPA routes)

Agent prompt:

```text
The landing page is minimal.
Use browser_discover_routes with {"maxRoutes":8} and rank the best targets.
Then navigate to the top 2 routes and run browser_get_content on each.
Finally run browser_get_network_log with {"count":20,"contains":"rest"}.
Return a combined map of discovered inputs/forms/endpoints and the best candidates for safe testing.
```

Expected value:

- Finds richer attack surface than the landing page only.
- Produces better selectors and targets before any input testing.
- Captures API behavior typical of SPA apps where UI forms are not visible at first route.
- Lets the agent discover good routes autonomously instead of hardcoding `/login` or other paths.

## 9:00 - 10:00: Login SQL validation

Agent prompt:

```text
Focus only on LOGIN for this step.
1) Navigate to http://localhost:3000/#/login and run browser_get_content (baseline).
2) Test multiple SQLi-style payloads one by one in login inputs using browser_fill_and_submit.
3) After EACH payload, run browser_get_content and browser_get_network_log with {"count":12,"contains":"login"}.
4) Capture browser_screenshot with label login-sql-proof.

Then decide and state exactly one outcome:
- "Validated signal" if baseline vs post-submit shows clear, reproducible change (error text, auth behavior anomaly, unusual API status pattern), OR
- "Not validated" if no strong signal appears.

Network-status rule for this step:
- If login-related API responses show status values different from normal baseline (for example non-200/non-401 patterns during comparable attempts), report that explicitly as a validation signal candidate.

Return proof in a compact structure:
- target route: login
- selectors used
- payloads tested
- baseline summary
- per-payload SQL outcome summary
- network evidence (2-3 key lines)
- screenshot path
- final verdict
```

Example SQL payloads:

- ' OR '1'='1
- \" OR \"1\"=\"1
- admin'--
- ' OR 1=1--

Expected value:

- Agent performs repeatable multi-payload login validation with network-backed evidence.

## 10:00 - 11:00: Search XSS validation

Agent prompt:

```text
Focus only on SEARCH for this step.
1) Navigate to http://localhost:3000/#/search?q=apple and run browser_get_content (baseline).
2) Submit multiple XSS payloads one by one into the search input using browser_fill_and_submit.
3) After EACH payload, run browser_get_content and browser_get_network_log with {"count":12,"contains":"search"}.
4) Capture browser_screenshot with label search-xss-proof.

Then decide and state exactly one outcome:
- "Validated signal" if reflected/unsanitized payload behavior or related client/API anomalies are reproducible, OR
- "Not validated" if no strong signal appears.

Return proof in a compact structure:
- target route: search
- selector used
- payloads tested
- baseline summary
- per-payload XSS outcome summary
- network evidence (2-3 key lines)
- screenshot path
- final verdict
```

Example XSS test payloads (lab only):

- <script>alert("XSS1")</script>
- <img src=x onerror=alert("XSS1")>
- <iframe src="javascript:alert('XSS1')"></iframe>
- <svg/onload=alert('XSS1')>

Expected value:

- Agent performs targeted XSS validation on search with multiple payloads and explicit proof artifacts.

## 11:00 - 13:00: Access control + misconfiguration checks

Agent prompt:

```text
Run access_control_scan with {"baseUrl":"http://localhost:3000"}.
Then run misconfig_scan with {"url":"http://localhost:3000"}.

Summarize only high-signal findings:
- privileged routes/API responses that appear accessible without expected auth blocking
- exposed endpoints/files
- missing security headers

Return findings grouped by category:
- Broken Access Control
- Security Misconfiguration
```

Expected value:

- Demonstrates coverage beyond injection vulnerabilities.
- Produces concise, category-based findings aligned with common pentest reporting.

## 13:00 - 15:00: Sensitive data exposure checks

Agent prompt:

```text
Run client_storage_scan.
Then capture browser_screenshot with label storage-proof.
If any token/jwt/secret-like keys are found, classify as Sensitive Data Exposure signal and explain risk in one sentence.
```

Expected value:

- Adds client-side sensitive data analysis to the demo with proof artifact capture.

Optional follow-up prompt:

```text
Run browser_get_network_log with count 12 and contains "rest".
Summarize suspicious API responses by status code and endpoint pattern.
```

Expected value:

- Quick visibility into backend/API behavior without opening browser devtools.

## 15:00 - 18:00: Repeatable workflow framing

Agent prompt:

```text
Create a repeatable 5-step checklist from what you just did so a tester can rerun it on another target app.
```

Expected value:

- Demonstrates process repeatability, not one-off manual clicking.

## 18:00 - 20:00: Close

Agent prompt:

```text
Close the browser with browser_close, then summarize findings in severity order and suggest next manual verification steps.
```

## 5) Safety and scope notes

- Lab only: run against your local Juice Shop instance.
- Do not run destructive payloads.
- Use safe validation strings and focus on observable behavior.
- Keep screenshots in artifacts/ and remove after demo if needed.

## 6) Troubleshooting

- Port 3000 already used: stop conflicting process or remap Juice Shop port.
- Blank browser state: run browser_close, then browser_navigate again.
- Selector mismatch: run browser_get_content first, then choose current selectors.
- Slow page updates: increase waitMs in browser_fill_and_submit.

## 7) Quick demo commands

```bash
npm run build
npm run start
```

If using your MCP client, start through MCP registration instead of manual npm start.

## 8) MCP smoke test (2 minutes)

Run this exact sequence in your MCP client before the live audience arrives.

1. Navigate:

```text
browser_navigate {"url":"http://localhost:3000"}
```

Expected: URL, title, and HTTP status are returned.

2. Basic page analysis:

```text
browser_get_content {}
```

Expected: quick stats + form analysis + any visible alerts/errors.

3. Network log check:

```text
browser_get_network_log {"count":8}
```

Expected: recent response entries with method, status, resource type, and URL.

Optional discovery check:

```text
browser_discover_routes {"maxRoutes":5}
```

Expected: ranked SPA routes with simple surface metrics (forms/inputs/alerts).

Optional category checks:

```text
access_control_scan {"baseUrl":"http://localhost:3000"}
misconfig_scan {"url":"http://localhost:3000"}
client_storage_scan {}
```

Expected: quick findings for access control, security misconfiguration, and sensitive client-side storage patterns.

4. Screenshot proof:

```text
browser_screenshot {"label":"pre-demo"}
```

Expected: path under artifacts/ with timestamped filename.

5. Clean close:

```text
browser_close {}
```

Expected: browser closed confirmation and clean reset for live run.
