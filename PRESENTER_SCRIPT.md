# Presenter Script (Focused Fleet Flow)

## Opening (30 sec)

- "This is a local, safe lab demo with OWASP Juice Shop."
- "Goal: prove agent + MCP effectiveness on two concrete tasks, not broad one-off scanning."

## Demo narrative

- Pain today: context switching, inconsistent triage steps, weak evidence capture.
- Value now: deterministic tool loop, compact proof artifacts, repeatable handoff.

## Step 1: Broken Access Control triage (3-4 min)

Prompt:

```text
Run access_control_scan with custom targets and blockedStatuses [401,403].
Then use api_request for suspicious APIs and summarize BAC signals with status evidence.
```

Talk track:

- "Agent tests route and API surfaces quickly with explicit expectations."
- "api_request gives deterministic HTTP proof in one call."

## Step 2: Reflected XSS signal workflow (4-5 min)

Prompt:

```text
Navigate to search, capture baseline with browser_get_content,
test safe XSS payloads with browser_fill_and_submit,
and after each attempt capture evidence_bundle with networkContains 'search'.
Return one verdict: Validated signal or Not validated.
```

Talk track:

- "The loop is payload -> observe -> evidence, consistently."
- "We are validating signals with artifacts, not auto-claiming exploitability."

## Step 3: Optional challenge progress proof (1-2 min)

Prompt:

```text
Run juice_challenge_status with nameContains 'xss' and summarize solved/unsolved items.
```

Talk track:

- "This adds objective progress visibility, not just subjective narration."

## Step 4: Close (1 min)

Prompt:

```text
Run browser_close, then output:
- Confirmed BAC signals
- Confirmed reflected-XSS signals
- Evidence artifacts
- Top 3 manual follow-up checks
```

Talk track:

- "Result is a concise triage package a security team can act on."

## Guardrails to say out loud

- Localhost target only.
- Safe payload strings only.
- No destructive actions.
- Human verification remains mandatory.

## Fallback lines if a step drifts

- "If browser state is stale, reset with browser_close and retry."
- "If selectors drift, run browser_get_content and adapt quickly."
- "The workflow is stable even when UI details change."

## Closing line (20 sec)

- "This is the practical value of MCP for AppSec: faster triage, stronger evidence, and cleaner team handoffs."
