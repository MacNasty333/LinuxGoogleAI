#!/usr/bin/env bash
# Ubuntu 26.04.1 LTS setup script for LinuxGoogleAI
# Tuned for a local CPU-only workstation (e.g., 6C/12T CPU, 16 GiB RAM)
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${HOME}/.local/share/linuxgoogleai-venv"
PRIMARY_MODEL="qwen3:4b"
OPTIONAL_HEAVY_MODEL="qwen3:8b"

echo "=== LinuxGoogleAI Setup (Ubuntu 26.04.1 LTS) ==="
echo "Project dir: ${PROJECT_DIR}"
echo "Local venv:  ${VENV_DIR}"

echo "[1/6] Checking system resources..."
uname -a
free -h | head -n 2
df -h / | tail -n 1
echo "CPU cores: $(nproc)"

echo "[2/6] Creating local Python virtualenv (outside Google Drive)..."
python3 -m venv "${VENV_DIR}"
source "${VENV_DIR}/bin/activate"
pip install --upgrade pip
pip install -e "${PROJECT_DIR}"

echo "[3/6] Preparing state directories..."
if [[ "${EUID}" -eq 0 ]]; then
    mkdir -p /var/lib/cis-agent/{backups,logs,reports}
    chmod 700 /var/lib/cis-agent /var/lib/cis-agent/{backups,logs,reports}
else
    mkdir -p "${PROJECT_DIR}/data/state"/{backups,logs,reports}
    chmod 700 "${PROJECT_DIR}/data/state"
fi

echo "[4/6] Checking Ollama..."
if ! command -v ollama >/dev/null 2>&1; then
    echo "Ollama not found. Install it from https://ollama.com/install.sh:"
    echo "  curl -fsSL https://ollama.com/install.sh | sh"
    echo "Then re-run this script to pull models and verify tool calling."
    exit 0
fi

if ! curl -sf http://localhost:11434/api/tags >/dev/null 2>&1; then
    echo "Starting Ollama service..."
    sudo systemctl enable --now ollama || true
    sleep 2
fi

echo "[5/6] Pulling recommended local model (tool-calling Qwen3 4B)..."
ollama pull "${PRIMARY_MODEL}"
read -r -p "Also pull optional 8B model (${OPTIONAL_HEAVY_MODEL}, ~5.0 GiB)? [y/N]: " PULL_HEAVY
if [[ "${PULL_HEAVY,,}" == "y" ]]; then
    ollama pull "${OPTIONAL_HEAVY_MODEL}"
fi

echo "Inspecting model template for tool-calling markers:"
ollama show "${PRIMARY_MODEL}" --template | head -n 20 || true

echo "[6/6] Running live tool-calling smoke test..."
export OLLAMA_API_BASE="http://localhost:11434"
cis-agent --doctor --smoke

echo ""
echo "Setup complete! Launch the agent with:"
echo "  source ${VENV_DIR}/bin/activate && cis-agent"
echo "Or launch the Google ADK dev UI with:"
echo "  source ${VENV_DIR}/bin/activate && adk web src/"
