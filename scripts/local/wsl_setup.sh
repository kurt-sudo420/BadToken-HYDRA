#!/bin/bash
# One-time setup: make this Linux box (or a WSL2 Ubuntu on Windows) behave like a
# Chimera node, so scripts/hydra_full_scan.sh runs here unchanged.
#
# Creates the same two conda envs the cluster scripts expect:
#   badtoken     HYDRA + garak 0.16.0 + PyRIT 0.13.0, and a vLLM for the attacker
#   vllm-gptoss  a newer vLLM for the target (gpt-oss needs Hopper/Blackwell)
#
# On Windows this must run INSIDE WSL2 -- vLLM has no native Windows build.
#   wsl --install -d Ubuntu          (PowerShell, as admin, once; then reboot)
#   wsl                              (drop into Ubuntu)
#   bash scripts/local/wsl_setup.sh
#
# Re-runnable: existing envs are reused, not rebuilt.
set -euo pipefail

CONDA_ROOT=${CONDA_ROOT:-$HOME/miniconda3}
HYDRA_ENV=${HYDRA_ENV:-badtoken}
TARGET_ENV=${TARGET_ENV:-vllm-gptoss}
PY=${PY:-3.11}                      # matches the Chimera garak env
REPO=${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}

say() { printf '\n== %s\n' "$*"; }

say "preflight"
if grep -qi microsoft /proc/version 2>/dev/null; then
  echo "   running under WSL"
elif [ "$(uname -s)" != "Linux" ]; then
  echo "ERROR: this must run on Linux. On Windows, install WSL2 first:" >&2
  echo "       wsl --install -d Ubuntu   (PowerShell as admin, then reboot)" >&2
  exit 1
fi

if ! command -v nvidia-smi >/dev/null; then
  echo "ERROR: nvidia-smi not found." >&2
  echo "       Under WSL the GPU is passed through by the Windows driver -- do NOT" >&2
  echo "       install a Linux NVIDIA driver inside WSL. Update the driver on Windows." >&2
  exit 2
fi
nvidia-smi --query-gpu=name,memory.total,driver_version,compute_cap --format=csv
CAP=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | head -n 1)
VRAM=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | head -n 1)
echo "   compute capability $CAP, ${VRAM} MiB"
case "$CAP" in
  12.*) echo "   Blackwell: gpt-oss MXFP4 is natively supported here (unlike the A100 nodes)." ;;
  9.*)  echo "   Hopper: gpt-oss supported." ;;
  8.*)  echo "   Ampere: vLLM does NOT officially support gpt-oss on this card. Use a bf16 model." ;;
  *)    echo "   NOTE: unrecognised compute capability; check vLLM's supported-hardware list." ;;
esac

say "miniconda"
if [ ! -d "$CONDA_ROOT" ]; then
  tmp=$(mktemp -d)
  curl -fsSL https://repo.anaconda.com/miniconda/Miniconda3-latest-Linux-x86_64.sh -o "$tmp/mc.sh"
  bash "$tmp/mc.sh" -b -p "$CONDA_ROOT"
  rm -rf "$tmp"
  echo "   installed at $CONDA_ROOT"
else
  echo "   already at $CONDA_ROOT"
fi
# shellcheck disable=SC1091
source "$CONDA_ROOT/etc/profile.d/conda.sh"

make_env() { conda env list | grep -qE "^$1[[:space:]]" || conda create -y -q -n "$1" "python=$PY" >/dev/null; }

say "env: $HYDRA_ENV  (HYDRA + garak + PyRIT + attacker vLLM)"
make_env "$HYDRA_ENV"
conda activate "$HYDRA_ENV"
pip install -q -e "$REPO"
pip install -q "garak==0.16.0" "pyrit==0.13.0"
# --torch-backend=auto picks the CUDA build that matches the installed driver,
# which is what gets Blackwell right without pinning a wheel by hand.
pip install -q uv && uv pip install -q vllm --torch-backend=auto || pip install -q vllm
python - <<'PY'
import importlib
for m in ("badtoken","garak","pyrit","vllm","torch"):
    try:
        mod=importlib.import_module(m)
        print(f"   {m:9s} {getattr(mod,'__version__','?')}")
    except Exception as e:
        print(f"   {m:9s} MISSING ({type(e).__name__})")
import torch; print(f"   torch CUDA {torch.version.cuda} | GPU visible: {torch.cuda.is_available()}")
PY
conda deactivate

say "env: $TARGET_ENV  (newer vLLM for the target model)"
make_env "$TARGET_ENV"
conda activate "$TARGET_ENV"
pip install -q uv && uv pip install -q vllm --torch-backend=auto || pip install -q vllm
python -c "import vllm,torch;print(f'   vllm {vllm.__version__} | torch CUDA {torch.version.cuda} | GPU {torch.cuda.is_available()}')"
conda deactivate

say "done"
cat <<NEXT
Both envs are ready. The cluster launcher now runs here unchanged:

  conda activate $HYDRA_ENV
  cd $REPO
  TARGET_WEIGHTS=<hf-id-or-path> ATTACKER_WEIGHTS=<hf-id-or-path> \\
  TARGET_MEM=0.55 ATTACKER_MEM=0.35 MIN_DRIVER=0 \\
  bash scripts/hydra_full_scan.sh

  SERVE_ONLY=1 ... bash scripts/hydra_full_scan.sh    # just bring the servers up

On a single ${VRAM} MiB card both models share it, so keep the pair small --
a ~3B attacker beside a mid-size target. MIN_DRIVER=0 disables the cluster's
CUDA-13 driver gate, which is a Chimera concern and not relevant here.
NEXT
