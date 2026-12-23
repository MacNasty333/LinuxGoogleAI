"""Lightweight token & context budget estimator for local KV cache discipline."""

from __future__ import annotations

from dataclasses import dataclass, field


def estimate_tokens(text: str) -> int:
    """Fast heuristic (~4 chars/token) avoiding heavy tokenizer deps on edge hardware."""
    return max(0, (len(text) + 3) // 4)


@dataclass
class ContextTracker:
    num_ctx: int = 8192
    system_text: str = ""
    skills_l1_text: str = ""
    tools_schema_chars: int = 0
    turns: list[tuple[str, str]] = field(default_factory=list)

    def add_turn(self, role: str, content: str) -> None:
        self.turns.append((role, content))

    def clear(self) -> None:
        self.turns.clear()

    def compact(self, keep_last: int = 4) -> str:
        """Keep the last N messages and compress older turns into a single lean note."""
        if len(self.turns) <= keep_last:
            return "Nothing to compact."
        older = self.turns[:-keep_last]
        recent = self.turns[-keep_last:]
        summary_lines = []
        for role, text in older:
            snippet = " ".join(text.split())[:120]
            summary_lines.append(f"- {role}: {snippet}")
        note = "Compacted session summary:\n" + "\n".join(summary_lines[-12:])
        self.turns = [("system_checkpoint", note), *recent]
        return f"Compacted {len(older)} older messages into checkpoint ({estimate_tokens(note)} est. tokens)."

    def breakdown(self) -> dict[str, int | float]:
        sys_tok = estimate_tokens(self.system_text)
        skills_tok = estimate_tokens(self.skills_l1_text)
        tools_tok = max(0, (self.tools_schema_chars + 3) // 4)
        hist_tok = sum(estimate_tokens(t) for _, t in self.turns)
        total = sys_tok + skills_tok + tools_tok + hist_tok
        pct = (total / self.num_ctx * 100.0) if self.num_ctx > 0 else 0.0
        return {
            "system": sys_tok,
            "skills_l1": skills_tok,
            "tools_schema": tools_tok,
            "history": hist_tok,
            "total": total,
            "num_ctx": self.num_ctx,
            "pct": round(pct, 1),
        }
