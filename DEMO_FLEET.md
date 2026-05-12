# Fleet Demo Runbook: MCP Security Scanner + Juice Shop

This is a focused alternative to `DEMO.md` for a short live demo that proves agent effectiveness on **2 concrete tasks**:

1. Broken Access Control (BAC) triage
2. Reflected XSS signal validation

## 1) Setup (local lab only)

1. Start Juice Shop:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

2. Build MCP server:

```bash
npm run build
```

3. Register MCP server in your client:

```bash
node c:/Repos/mcp-security-scanner/dist/index.js
```

## 2) Tools to highlight in this demo

- `access_control_scan` (with optional custom routes/APIs)
- `api_request`
- `browser_navigate`
- `browser_get_content`
- `browser_fill_and_submit`
- `evidence_bundle`
- `juice_challenge_status`
- `browser_close`

## 3) Demo objective and success criteria

The demo succeeds when you show:

1. At least one reproducible BAC signal with route/API status evidence.
2. A reflected-XSS-style signal workflow with baseline vs post-submit evidence.
3. A compact evidence output suitable for handoff/reporting.

## 4) One prompt for `/fleet` (copy/paste)

Use this as a **single end-to-end prompt** in `/fleet run`:

```text
Target: http://localhost:3000 (local lab only).
Goal: show 2 tasks with evidence:
1) Broken Access Control triage
2) Reflected XSS signal validation

Execution plan:
A) BAC triage
- Run access_control_scan with:
  {
    "baseUrl":"http://localhost:3000",
    "routeTargets":["#/administration","#/accounting","#/basket"],
    "apiTargets":["/api/Users","/rest/user/whoami","/rest/basket/1"],
    "blockedStatuses":[401,403]
  }
- For any API result not blocked by 401/403, run api_request on that endpoint.
- Include expectedStatus when useful.

B) Reflected XSS workflow (search route only)
- browser_navigate {"url":"http://localhost:3000/#/search?q=apple"}
- browser_get_content {}
- Test payloads one by one with browser_fill_and_submit on search input:
  - <script>alert("XSS1")</script>
  - <img src=x onerror=alert("XSS1")>
  - <svg/onload=alert('XSS1')>
- After each payload, gather evidence_bundle:
  {"networkContains":"search","networkCount":12,"screenshotLabel":"fleet-xss"}
- Decide exactly one verdict: "Validated signal" or "Not validated".

C) Optional challenge progress check
- juice_challenge_status {"baseUrl":"http://localhost:3000","nameContains":"xss","limit":10}

D) Close
- Run browser_close.

Return final output in this exact structure:
- Confirmed BAC signals (with status evidence)
- Confirmed reflected-XSS signals (or not validated)
- Evidence artifacts created (screenshots/log highlights)
- Top 3 manual follow-up checks
```

## 5) Detailed step-by-step flow (optional)

## Step A: BAC triage (high signal, deterministic)

Agent prompt:

```text
Run access_control_scan with:
{
  "baseUrl":"http://localhost:3000",
  "routeTargets":["#/administration","#/accounting","#/basket"],
  "apiTargets":["/api/Users","/rest/user/whoami","/rest/basket/1"],
  "blockedStatuses":[401,403]
}

Then run api_request for each API that looked suspicious (status not in 401/403),
and include expectedStatus where relevant.
Summarize only strong BAC signals with supporting status lines.
```

What to emphasize:

- Agent performs repeatable route + API triage quickly.
- `api_request` provides deterministic follow-up proof without manual browser clicks.

## Step B: Reflected XSS signal workflow (safe lab validation)

Agent prompt:

```text
Focus on search only.
1) browser_navigate {"url":"http://localhost:3000/#/search?q=apple"}
2) browser_get_content {}
3) Test payloads one by one via browser_fill_and_submit on search input.
4) After each payload, compare behavior and gather evidence_bundle with:
   {"networkContains":"search","networkCount":12,"screenshotLabel":"fleet-xss"}

Payload set (lab-safe strings):
- <script>alert("XSS1")</script>
- <img src=x onerror=alert("XSS1")>
- <svg/onload=alert('XSS1')>

Return exactly one verdict:
- "Validated signal" or "Not validated"
```

What to emphasize:

- Agent loops payload -> observe -> capture evidence consistently.
- `evidence_bundle` reduces multi-tool noise into one report-ready block.

## Step C: Optional progress proof (challenge lens)

Agent prompt:

```text
Run juice_challenge_status with:
{"baseUrl":"http://localhost:3000","nameContains":"xss","limit":10}

Return a concise solved/unsolved status summary.
```

What to emphasize:

- Objective scoreboard-style progress is visible, not only narrative claims.

## Step D: Close cleanly

Agent prompt:

```text
Run browser_close.
Then provide final summary in this format:
- Confirmed BAC signals
- Confirmed reflected-XSS signals
- Evidence artifacts created
- Top 3 manual follow-up checks
```

## 6) Safety and scope notes

- Lab targets only (`localhost` / `127.0.0.1`).
- No destructive payloads or denial techniques.
- Treat findings as triage signals; human verification still required.

## 7) Fast troubleshooting

- Empty/old page state: `browser_close` -> `browser_navigate` again.
- Selector mismatch: run `browser_get_content` and refresh selectors.
- Weak evidence: increase `networkCount` in `evidence_bundle` and retry.
