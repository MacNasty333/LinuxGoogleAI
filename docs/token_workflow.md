# Low-Token Workflow Reference

Quick commands for keeping the local 8B/4B KV cache lean during long hardening sessions:

- `/context` — inspect approximate token breakdown (system prompt, skill metadata, tool schemas, chat history).
- `/compact` — summarize older conversation turns into a lean checkpoint without losing findings.
- `/clear` — reset conversation history cleanly when switching to a new CIS section.
- `/model ollama_chat/qwen3:4b` — switch to the faster 4B model for rapid triage on 1x16 GiB RAM.
- Always query single CIS controls (`cis_get_control`) or short search lists (`cis_search_controls`) instead of loading whole benchmark sections into context.
