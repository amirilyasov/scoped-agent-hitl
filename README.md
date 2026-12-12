# scoped-agent-hitl

**Fail-closed multi-tenant knowledge projection and 3-gate Human-in-the-Loop (HITL) escalation bridge for sandboxed AI agents.**

Zero external dependencies (Python 3.10+ stdlib). Extracted from a production 7-agent Discord/Telegram deployment serving both private executive workflows and scoped multi-user spaces (collaborative channels & household workspaces).

---

## The Problem

Organizations and power users want to deploy scoped AI assistants for external teams, departments, or household members backed by a shared knowledge base — **without**:
- Leaking private, financial, or executive records into the child workspace
- Letting a compromised group/external chat prompt-inject the privileged orchestrator agent
- Burning LLM tokens automatically on untrusted chatter
- Allowing unreviewed AI replies or bot-to-bot mention loops to fire into external channels

---

## Architecture: Fail-Closed Projection + 3-Gate HITL Bridge

```mermaid
sequenceDiagram
    participant U as External / Tenant User
    participant T as Scoped Tenant Agent<br/>(Workspace-Locked)
    participant G as 3-Gate Bridge<br/>(Zero-Token Python)
    participant H as Human Supervisor
    participant O as Privileged Orchestrator<br/>(Master KB + Calendar)

    Note over O,T: One-Way Fail-Closed Sync (ScopeProjector)<br/>Projects ONLY dual-confirmed scope records; blocks master financial/secret files

    U->>T: Question requiring private/master context
    T->>G: Write capped JSON ticket (E01)<br/>status = awaiting_supervisor

    rect rgb(30, 41, 59)
    Note over G,H: Gate 1 — Zero-Token Permission Ping
    G->>H: New ticket E01 (summary only, 0 LLM tokens)
    H-->>G: Approve Gate 2 lookup
    end

    rect rgb(30, 41, 59)
    Note over G,O: Gate 2 — Sterile Lookup (No Raw Chat History)
    G->>O: Validated JSON ticket in <<<UNTRUSTED>>> markers
    O-->>G: Draft minimal-disclosure answer
    G->>H: Preview proposed answer
    end

    rect rgb(30, 41, 59)
    Note over G,U: Gate 3 — Approved Dispatch (0 LLM tokens)
    H-->>G: Approve / Edit / Reject
    G->>U: Post ONLY approved text to trusted _meta.json channel_id
    G->>T: Append approved decision to tenant notes.md
    end
```

---

## Core Components

### 1. `ScopeProjector` — Fail-Closed Multi-Tenant KB Sync
- **Dual-confirmation scoping:** Requires *both* master `_index.json` and each record's `manifest.json` to declare `status: "active"` and `scope == target_scope`.
- **Automatic revocation pruning:** If a record's scope changes back to `private`, the next sync deletes its copy from the tenant workspace automatically.
- **Origin-aware file filtering:** Blocks sensitive master-origin files (`financial.md`, `secrets.md`) and dotfiles, while allowing tenant-origin records to hold their own budgets.
- **Slug collision guard:** Prevents tenants from probing or colliding with private master slugs.

### 2. `EscalationManager` — 3-Gate Zero-Token HITL Escalation
- **Gate 1 (`scan_gate1`, 0 LLM tokens):** Discovers pending escalation tickets and pings the human supervisor once.
- **Gate 2 (`lookup_gate2`):** Routes via zero-token keyword classifier (`logistics` | `research` | `orchestrator`) and passes *only* the sanitized, length-capped, delimiter-wrapped JSON ticket (never raw untrusted chat logs).
- **Gate 3 (`approve_gate3` / `reject_gate3`, 0 LLM tokens):** Anchors outbound delivery strictly to the trusted `channel_id` from `_meta.json` (defeating channel-ID spoofing on disk), posts only human-approved text, and appends an audit entry to `notes.md`.

### 3. `NudgeGuard` — Rate-Limited Outbound Directive Gate
- Enforces supervisor origin allowlists, per-channel cooldowns (`60s`), rolling hourly caps (`6/hr`), `@everyone`/`@here` scrubbing, and opt-in bot-mention filtering to prevent runaway bot-to-bot loops.

---

## Quick Start

```bash
pip install -e .

# Project only dual-confirmed "shared" records from master KB into a tenant workspace
scoped-agent-hitl project --master-dir ./master-kb --tenant-dir ./tenant-ws --scope shared

# Gate 1: Zero-token scan for awaiting_supervisor escalation tickets
scoped-agent-hitl scan --tenants-root ./tenants

# Gate 3: Approve with optional supervisor wording override
scoped-agent-hitl approve --tenants-root ./tenants E01 --text "Thursday 3:00 PM ET works."
```

---

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

---

## License

MIT — see [LICENSE](./LICENSE).
