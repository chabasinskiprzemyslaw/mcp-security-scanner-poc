# Presenter Script (One Page)

## Opening (30 sec)

- "This is a local lab demo using OWASP Juice Shop and a local MCP server."
- "The goal is faster pentest reconnaissance and repeatable validation, not destructive exploitation."

## Narrative arc

- Manual workflow pain: tool switching, ad-hoc notes, hard-to-repeat steps.
- Agent + MCP workflow: one conversational loop, deterministic tool calls, immediate evidence capture.

## Demo flow and talking points

## Step 1: Recon in one prompt (2-3 min)

Prompt:

```text
Use browser_navigate for http://localhost:3000, then browser_get_content.
Summarize forms, input fields, URL params, and visible error signals.
```

Talk track:

- "In one pass, we have structured attack surface context."
- "This cuts the initial recon time and avoids blind guessing."

## Step 2: Controlled payload test (4-5 min)

Prompt:

```text
Try safe SQLi-style strings in likely searchable or login-related fields using browser_fill_and_submit.
After each submit, run browser_get_content and compare changes.
```

Talk track:

- "The agent iterates quickly and reports behavior, not hype."
- "We are validating signals, not claiming automatic exploitation."

## Step 3: Evidence and API visibility (4-5 min)

Prompt:

```text
Capture a screenshot with browser_screenshot label demo-proof.
Then run browser_get_network_log with count 12 and contains "rest".
Summarize notable API responses.
```

Talk track:

- "Now we have artifacts and network traces for a report-ready narrative."
- "This supports reproducible findings across team members."

## Step 4: Close and next actions (2 min)

Prompt:

```text
Run browser_close.
Summarize findings in severity order and list top 3 manual verification steps.
```

Talk track:

- "The output is now a prioritized triage list, not just raw logs."

## Guardrails to state explicitly

- Local-only target in a controlled lab.
- Safe payload strings only.
- No destructive actions.
- Human validation required before any formal finding.

## Fallback lines if anything breaks

- "Selector drift is normal; we re-run browser_get_content and adapt selectors."
- "If state is stale, we run browser_close and restart from browser_navigate."
- "The workflow remains repeatable even when a page changes."

## 20-second closing

- "This stack helps pentesters move from manual browsing to repeatable, evidence-backed recon loops."
- "The value is speed, consistency, and better handoff quality across security teams."
