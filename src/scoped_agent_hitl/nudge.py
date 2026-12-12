"""
nudge.py -- Rate-Limited, Scrubbed Outbound Directive Gate
==========================================================
Enforces deterministic safety guardrails whenever a supervisor sends an
authorized outbound directive into a scoped/external channel:
- Origin allowlist (only trusted supervisor origins may invoke)
- Per-channel cooldown + rolling hourly cap
- Mass-ping (`@everyone`, `@here`) and unapproved bot-mention scrubbing
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MASS_PING_RE = re.compile(r"@(everyone|here)\b", re.IGNORECASE)
BOT_MENTION_RE = re.compile(r"<@!?(\d{15,22})>")


@dataclass(frozen=True)
class NudgePolicy:
    allowed_origins: frozenset[str]
    cooldown_seconds: int = 60
    max_per_hour: int = 6
    max_message_chars: int = 600
    bot_user_ids: frozenset[str] = field(default_factory=frozenset)


def scrub_outbound_text(
    text: str,
    max_chars: int = 600,
    bot_user_ids: frozenset[str] = frozenset(),
    allow_bot_mentions: bool = False,
) -> str:
    """Strip mass pings, control chars, and unapproved bot mentions to prevent bot-to-bot loops."""
    cleaned = re.sub(r"[\r\x00-\x08\x0b-\x1f\x7f]+", "", str(text or "")).strip()
    cleaned = MASS_PING_RE.sub("[ping-removed]", cleaned)

    if not allow_bot_mentions and bot_user_ids:
        def _replace(match: re.Match[str]) -> str:
            uid = match.group(1)
            return "[bot-mention-removed]" if uid in bot_user_ids else match.group(0)

        cleaned = BOT_MENTION_RE.sub(_replace, cleaned)

    if len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


class NudgeGuard:
    """Stateful rate limiter & origin validator for supervisor-triggered outbound nudges."""

    def __init__(self, state_path: Path, policy: NudgePolicy) -> None:
        self.state_path = Path(state_path)
        self.policy = policy

    def _load(self) -> dict[str, list[float]]:
        if self.state_path.is_file():
            data = json.loads(self.state_path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                return {str(k): [float(t) for t in v] for k, v in data.items() if isinstance(v, list)}
        return {}

    def _save(self, state: dict[str, list[float]]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    def authorize_and_prepare(
        self,
        channel_id: str,
        origin: str,
        message: str,
        allow_bot_mentions: bool = False,
        now_ts: float | None = None,
    ) -> str:
        """Validate origin & rate limits, record timestamp, and return scrubbed outbound text."""
        if origin not in self.policy.allowed_origins:
            raise PermissionError(f"Unauthorized nudge origin '{origin}'.")

        now = float(now_ts if now_ts is not None else time.time())
        state = self._load()
        recent = [ts for ts in state.get(channel_id, []) if now - ts < 3600.0]

        if recent and (now - max(recent)) < self.policy.cooldown_seconds:
            wait_s = int(self.policy.cooldown_seconds - (now - max(recent))) + 1
            raise RuntimeError(f"Channel '{channel_id}' is in cooldown ({wait_s}s remaining).")

        if len(recent) >= self.policy.max_per_hour:
            raise RuntimeError(f"Channel '{channel_id}' reached hourly limit ({self.policy.max_per_hour}/hr).")

        scrubbed = scrub_outbound_text(
            message,
            max_chars=self.policy.max_message_chars,
            bot_user_ids=self.policy.bot_user_ids,
            allow_bot_mentions=allow_bot_mentions,
        )
        if not scrubbed:
            raise ValueError("Outbound message is empty after sanitization.")

        recent.append(now)
        state[channel_id] = recent
        self._save(state)
        return scrubbed
