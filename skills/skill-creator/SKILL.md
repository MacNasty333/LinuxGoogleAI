---
name: skill-creator
description: Scaffold a valid new Google ADK SKILL.md skill or Python tool plugin inside LinuxGoogleAI so new security capabilities can be added cleanly.
---

# Creating New Skills & Tools

Use this skill when the user wants to extend the agent with a new workflow, security check, or external tool.

## Adding an ADK Skill (`skills/<name>/SKILL.md`)
- Directory name must be lowercase kebab-case (e.g., `apparmor-tuning`).
- `SKILL.md` must begin with YAML frontmatter containing `name` and `description`:
  ```markdown
  ---
  name: my-new-skill
  description: One-line summary telling the agent when to load this skill.
  ---

  # Instructions
  Step-by-step workflow...
  ```
- Put optional bulky docs in `references/` and helper scripts in `scripts/` so progressive disclosure keeps startup tokens low.
- Run `/skills list` or restart the session to reload.

## Adding a Python Tool Plugin (`plugins/tools/<name>.py`)
- Export a module-level `TOOLS = [my_func]` list.
- Every function **must** have Python type annotations and a clear docstring (Ollama/Qwen3 uses these directly to generate reliable JSON tool schemas).
- Route any host command execution through `SafetyGuard` — never bypass `audit` mode or approval prompts.
- Run `/tools reload` to register without restarting.
