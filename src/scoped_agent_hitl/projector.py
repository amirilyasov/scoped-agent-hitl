"""
projector.py -- Fail-Closed Multi-Tenant Knowledge Base Scope Projector
=======================================================================
Projects ONLY explicitly scoped, active records from a master KB directory
into a tenant-isolated workspace directory.

Security Guarantees:
- Pure Python stdlib; zero LLM involvement.
- Dual-confirmation fail-closed check: requires BOTH `_index.json` AND each
  record's `manifest.json` to declare `status == "active"` and `scope == <tenant_scope>`.
- Automatic revocation pruning: previously projected records whose scope or status
  changes are deleted from the tenant workspace on the next sync.
- Origin-aware file filtering: blocks sensitive master-origin files (e.g.
  `financial.md`, `secrets.md`) and dotfiles while allowing tenant-origin records
  to maintain their own permitted files.
- Strict path-traversal containment on all record slugs and relative paths.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}$")

DEFAULT_ALLOWED_FILES = frozenset(
    {
        "manifest.json",
        "summary.md",
        "context.md",
        "status.json",
        "timeline.md",
        "notes.md",
        "tasks.md",
    }
)
DEFAULT_BLOCKED_MASTER_FILES = frozenset({"financial.md", "secrets.md", ".share_review_state.json"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


@dataclass(frozen=True)
class ScopeProjectionPolicy:
    """Declarative boundary policy for projecting master records into a tenant workspace."""

    target_scope: str
    tenant_origin: str = "tenant"
    allowed_files: frozenset[str] = DEFAULT_ALLOWED_FILES
    blocked_master_origin_files: frozenset[str] = DEFAULT_BLOCKED_MASTER_FILES
    tenant_origin_extra_files: frozenset[str] = field(default_factory=lambda: frozenset({"financial.md"}))


class ScopeProjector:
    """Deterministic one-way projector enforcing fail-closed multi-tenant isolation."""

    def __init__(self, master_dir: Path, tenant_dir: Path, policy: ScopeProjectionPolicy) -> None:
        self.master_dir = Path(master_dir).resolve()
        self.tenant_dir = Path(tenant_dir).resolve()
        self.policy = policy

    def _resolve_record_dir(self, entry: dict[str, Any]) -> Path | None:
        slug = str(entry.get("slug") or "").strip().lower()
        if not SLUG_RE.match(slug):
            return None
        rel = entry.get("summary_path") or f"{slug}/summary.md"
        candidate = (self.master_dir / rel).resolve()
        try:
            candidate.relative_to(self.master_dir)
        except ValueError:
            return None
        return candidate.parent if candidate.parent.is_dir() else None

    def _is_in_scope(self, entry: dict[str, Any], record_dir: Path) -> tuple[bool, dict[str, Any]]:
        """Dual-confirmation fail-closed check across both index and per-record manifest."""
        if entry.get("status") != "active" or entry.get("scope") != self.policy.target_scope:
            return False, {}
        manifest_path = record_dir / "manifest.json"
        if not manifest_path.is_file():
            return False, {}
        manifest = _read_json(manifest_path)
        if not isinstance(manifest, dict):
            return False, {}
        if manifest.get("status") != "active" or manifest.get("scope") != self.policy.target_scope:
            return False, manifest
        return True, manifest

    def check_tenant_create_slug(self, slug: str) -> None:
        """
        Collision guard: prevent a tenant from creating or probing a slug that already
        exists privately in the master KB.
        """
        cleaned = slug.strip().lower()
        if not SLUG_RE.match(cleaned):
            raise ValueError(f"Invalid slug '{slug}': must match {SLUG_RE.pattern}")
        if (self.master_dir / cleaned).exists():
            raise ValueError(f"Slug '{cleaned}' is unavailable (collision guard).")

    def sync(self, dry_run: bool = False) -> dict[str, Any]:
        """Project all authorized records into tenant_dir/records and prune revoked slugs."""
        index_path = self.master_dir / "_index.json"
        if not index_path.is_file():
            raise FileNotFoundError(f"Master index not found: {index_path}")

        raw_index = _read_json(index_path)
        entries = raw_index.get("records") if isinstance(raw_index, dict) else raw_index
        if not isinstance(entries, list):
            raise ValueError("Master _index.json must be a list or an object containing a 'records' list.")

        records_root = self.tenant_dir / "records"
        if not dry_run:
            records_root.mkdir(parents=True, exist_ok=True)

        projected: list[dict[str, Any]] = []
        active_slugs: set[str] = set()
        skipped_records: list[str] = []

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            slug = str(entry.get("slug") or "").strip().lower()
            record_dir = self._resolve_record_dir(entry)
            if record_dir is None:
                if slug:
                    skipped_records.append(slug)
                continue

            ok, manifest = self._is_in_scope(entry, record_dir)
            if not ok:
                skipped_records.append(slug)
                continue

            origin = str(manifest.get("origin") or "master").strip().lower()
            allowed = set(self.policy.allowed_files)
            if origin == self.policy.tenant_origin:
                allowed.update(self.policy.tenant_origin_extra_files)

            target_record_dir = records_root / slug
            copied_files: list[str] = []
            blocked_files: list[str] = []

            if not dry_run:
                target_record_dir.mkdir(parents=True, exist_ok=True)

            for src in sorted(record_dir.iterdir()):
                if not src.is_file():
                    continue
                fname = src.name
                if fname.startswith("."):
                    blocked_files.append(fname)
                    continue
                if origin != self.policy.tenant_origin and fname.lower() in self.policy.blocked_master_origin_files:
                    blocked_files.append(fname)
                    continue
                if fname not in allowed:
                    blocked_files.append(fname)
                    continue
                copied_files.append(fname)
                if not dry_run:
                    shutil.copy2(src, target_record_dir / fname)

            if not dry_run and target_record_dir.is_dir():
                for existing in list(target_record_dir.iterdir()):
                    if existing.is_file() and existing.name not in copied_files:
                        existing.unlink()

            active_slugs.add(slug)
            projected.append(
                {
                    "slug": slug,
                    "title": entry.get("title") or manifest.get("title") or slug,
                    "scope": self.policy.target_scope,
                    "origin": origin,
                    "files": copied_files,
                    "blocked_files": blocked_files,
                }
            )

        # Prune any previously projected slug that is no longer authorized
        pruned_slugs: list[str] = []
        if records_root.is_dir():
            for child in sorted(records_root.iterdir()):
                if child.is_dir() and child.name not in active_slugs:
                    pruned_slugs.append(child.name)
                    if not dry_run:
                        shutil.rmtree(child)

        tenant_index = {
            "scope": self.policy.target_scope,
            "synced_at": _utc_now_iso(),
            "record_count": len(projected),
            "records": projected,
        }
        if not dry_run:
            _write_json(records_root / "_index.json", tenant_index)

        return {
            "scope": self.policy.target_scope,
            "dry_run": dry_run,
            "projected": projected,
            "skipped_records": skipped_records,
            "pruned_slugs": pruned_slugs,
        }
