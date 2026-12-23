#!/usr/bin/env bash
# Stage 5 hardening steps have been consolidated into 'cis-agent --apply'.
# This wrapper forwards cleanly to the single executable baseline runner.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

# Resolve the invoking user's virtualenv when launched via sudo
TARGET_USER="${SUDO_USER:-${USER}}"
TARGET_HOME="$(getent passwd "${TARGET_USER}" | cut -d: -f6 || true)"
VENV_BIN="${TARGET_HOME:-${HOME}}/.local/share/linuxgoogleai-venv/bin/cis-agent"

if [[ -x "${VENV_BIN}" ]]; then
  exec "${VENV_BIN}" --apply "$@"
fi

exec cis-agent --apply "$@"
