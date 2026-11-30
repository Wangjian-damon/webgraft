---
name: webgraft
description: Connect and operate any enterprise internal admin portal, legacy ERP, CRM, or authorized web app directly inside chat at 100x pure-HTTP speed via the WebGraft MCP server (connect_app, list_apps, match_intent, describe_capability, run_read, run_write), with Pre-Flight validation, human approval on sensitive writes, Post-Write Read-Back verification, and Bundle-Diff self-healing.
---

# WebGraft — Zero-UI Enterprise Web Bridge

Use the `webgraft` MCP tools whenever the user asks to connect to, query, inspect, or operate any web application, internal management portal, ERP, CRM, or admin system.

## Workflow Rules

1. **Zero-Friction Connection (`connect_app`)**:
   - When the user gives a web portal URL (for example `http://127.0.0.1:4180` or an intranet ERP URL), call `connect_app` with `login: "auto"` and `verify: true`.
   - If the portal requires login, WebGraft automatically opens a Chrome login window and closes it once the user signs in — no terminal steps needed.
   - Use `list_apps` first if the user refers to an already-connected system.
2. **Natural-Language Intent Routing (`match_intent`)**:
   - Before guessing endpoints, call `match_intent(request)` with the user's plain-language Chinese or English request.
   - If `missingRequired` has fields, ask the user for those exact values concisely before executing.
3. **Strict Read vs Write Safety**:
   - For all `READ` and `READ_POST` lookups, call **`run_read`** immediately (0 browser, millisecond execution). Never attempt mutating calls through `run_read`.
   - For any **`WRITE`** or **`DANGEROUS_WRITE`** operation (such as approving orders, refunding, updating tiers, deleting records, changing permissions):
     - **Before calling `run_write`**, if the user has not yet explicitly confirmed the exact target ID and mutation impact in the current turn, present a concise 3-line confirmation preview (App, Action & Risk Level, Exact Target & Args) and ask the user to confirm.
     - Always fill `impactSummary` clearly when invoking `run_write` so the Agent harness permission prompt is human-readable.
     - If `run_write` returns `status: "APPROVAL_REQUIRED"` (strict-ticket mode), show the `ticketId` clearly and wait for human approval.
4. **Always Report Quality Gate Proof**:
   - After `run_write` succeeds, explicitly report the `qualityGate.postWriteVerification` read-back snapshot (`verified: true`, confirmed post-write status) to the user so they know the change truly persisted.
   - If `healed` (`BUNDLE_DIFF_SELF_HEAL`) fired during execution, briefly note that WebGraft detected a portal upgrade and auto-adapted seamlessly.
