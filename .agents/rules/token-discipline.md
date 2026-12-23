---
trigger: always_on
description: "Strict token and context-window discipline to prevent bloated outputs and preserve local KV cache."
---

# Token & Context Discipline

Follow these rules on every turn to minimize token consumption and preserve context quality:

1. **Targeted Reads Only:** Never scan, list, or read the entire repository unless explicitly asked. Read only the specific files or line ranges required for the current task. Use targeted search before opening full files.
2. **Ignore Noise & Artifacts:** Never read or index `node_modules/`, `.git/`, `dist/`, `build/`, `.venv/`, `__pycache__/`, lockfiles, minified bundles, logs, or raw PDF/data dumps.
3. **No Unsolicited Sub-Agents:** Do not spawn background sub-agents for single-module or routine tasks. Work directly in the main thread unless parallel delegation is explicitly requested.
4. **Filter Command Output:** Scope and cap test, linter, and audit command output (`--quiet`, line caps, concise summaries) so large logs do not flood context.
5. **Minimal, Focused Responses:** Keep explanations concise. Output only changed hunks or targeted edits when modifying files.
6. **Plan Before Large Edits:** For changes touching more than 3 files, state a brief 3–5 bullet plan listing the exact files before making changes.
