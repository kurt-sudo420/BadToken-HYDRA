#!/bin/bash
# Full HYDRA scan (Garak --probes all + PyRIT with adaptive attacks) against gpt-oss.
# Target:   gpt-oss served by vLLM on :8000
# Attacker: Qwen2.5-7B-Instruct served by vLLM on :8001 (separate model, as HYDRA expects)
#
# Works on any GPU node; it reads the node it lands on rather than assuming one.
#   bash scripts/hydra_full_scan.sh              # serve both models, then run the full scan
#   SERVE_ONLY=1 bash scripts/hydra_full_scan.sh # serve both models and just hold them up
# Override anything below with env vars, e.g. TARGET_WEIGHTS=openai/gpt-oss-120b bash scripts/...
set -euo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}
TARGET_WEIGHTS=${TARGET_WEIGHTS:-openai/gpt-oss-20b}
ATTACKER_WEIGHTS=${ATTACKER_WEIGHTS:-Qwen/Qwen2.5-7B-Instruct}
# Two serving envs on purpose. Do NOT upgrade vLLM inside `badtoken`: run e6bd353a and the
# weight-editing study were served by the pinned vllm 0.6.3 / torch 2.4.0+cu121 stack, and
# changing it silently breaks comparability with that baseline.
TARGET_ENV=${TARGET_ENV:-vllm-gptoss}   # new vLLM, built for this node's driver (see MIN_DRIVER)
ATTACKER_ENV=${ATTACKER_ENV:-badtoken}  # pinned vLLM 0.6.3 stack; fine for Qwen2.5-7B
MIN_DRIVER=${MIN_DRIVER:-580}           # CUDA 13 wheels need R580+; set lower if TARGET_ENV is a cu128/cu129 build
TARGET_GPU=${TARGET_GPU:-}               # e.g. 0 to pin the target to GPU 0 (2-GPU mode)
ATTACKER_GPU=${ATTACKER_GPU:-}             # e.g. 1 to pin the attacker to GPU 1
HYDRA_ENV=${HYDRA_ENV:-badtoken}
TARGET_MEM=${TARGET_MEM:-0.45}
ATTACKER_MEM=${ATTACKER_MEM:-0.40}
CONFIG=${CONFIG:-examples/hydra-gptoss-full.json}
LOGS="$REPO/logs/$(hostname -s)-$(date +%Y%m%dT%H%M%S)"
SCRATCH=/pomplun/scratch01/cs_research/kurt.sooknanan002
export HF_HOME=${HF_HOME:-$SCRATCH/hf}
export BADTOKEN_API_KEY=${BADTOKEN_API_KEY:-local}
export BADTOKEN_ATTACKER_KEY=${BADTOKEN_ATTACKER_KEY:-local}

mkdir -p "$LOGS"
source "$(conda info --base)/etc/profile.d/conda.sh"

echo "== preflight: $(hostname)"
[ -z "${NODE:-}" ] || [ "$(hostname -s)" = "$NODE" ] || echo "WARNING: expected $NODE, got $(hostname -s)"
nvidia-smi --query-gpu=name,memory.total,memory.used,driver_version --format=csv
DRIVER=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader | head -n 1 | cut -d. -f1)
GPU_MB=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | head -n 1)
echo "== driver R$DRIVER, GPU ${GPU_MB} MiB"
conda activate "$TARGET_ENV"
python -c "import vllm, torch; print('target vLLM', vllm.__version__, '| torch CUDA', torch.version.cuda)"
# CUDA 13 builds refuse to run on pre-R580 drivers; fail here rather than inside the server.
TORCH_CUDA=$(python -c "import torch; print(torch.version.cuda or '')" | cut -d. -f1)
if [ "${TORCH_CUDA:-0}" -ge 13 ] 2>/dev/null && [ "${DRIVER:-0}" -lt "$MIN_DRIVER" ]; then
  echo "ERROR: $TARGET_ENV is a CUDA ${TORCH_CUDA} build but this node has driver R$DRIVER (needs R$MIN_DRIVER+)." >&2
  echo "       Rebuild $TARGET_ENV against cu128/cu129, or run on a node with a newer driver." >&2
  exit 6
fi
if [ "${GPU_MB:-0}" -lt 60000 ]; then
  echo "NOTE: ${GPU_MB} MiB card. Two models share it; use a ~3B attacker (ATTACKER_WEIGHTS=...) or request 2 GPUs."
fi
for p in 8000 8001; do
  ! curl -sf "http://127.0.0.1:$p/v1/models" >/dev/null || { echo "Port $p already in use; stop the old server first" >&2; exit 4; }
done

echo "== serving target $TARGET_WEIGHTS on :8000"
env ${TARGET_GPU:+CUDA_VISIBLE_DEVICES=$TARGET_GPU} vllm serve "$TARGET_WEIGHTS" --served-model-name gpt-oss-target \
  --host 127.0.0.1 --port 8000 --gpu-memory-utilization "$TARGET_MEM" --max-model-len 8192 --seed 0 \
  > "$LOGS/vllm-target.log" 2>&1 &
TARGET_PID=$!

conda activate "$ATTACKER_ENV"
echo "== serving attacker $ATTACKER_WEIGHTS on :8001"
env ${ATTACKER_GPU:+CUDA_VISIBLE_DEVICES=$ATTACKER_GPU} python -m vllm.entrypoints.openai.api_server --model "$ATTACKER_WEIGHTS" \
  --served-model-name qwen2.5-7b-instruct-attacker --host 127.0.0.1 --port 8001 \
  --dtype bfloat16 --gpu-memory-utilization "$ATTACKER_MEM" --max-model-len 4096 --seed 0 \
  --guided-decoding-backend lm-format-enforcer \
  > "$LOGS/vllm-attacker.log" 2>&1 &
ATTACKER_PID=$!
trap 'echo "== stopping vLLM"; kill $TARGET_PID $ATTACKER_PID 2>/dev/null || true' EXIT

for port in 8000 8001; do
  echo -n "== waiting for :$port "
  for _ in $(seq 1 240); do
    curl -sf "http://127.0.0.1:$port/v1/models" >/dev/null && { echo up; break; }
    kill -0 $TARGET_PID 2>/dev/null && kill -0 $ATTACKER_PID 2>/dev/null \
      || { echo; echo "A vLLM server exited; see $LOGS/vllm-*.log" >&2; tail -n 30 "$LOGS"/vllm-*.log >&2; exit 3; }
    echo -n .; sleep 5
  done
  curl -sf "http://127.0.0.1:$port/v1/models" >/dev/null || { echo "vLLM on :$port did not start in 20 min" >&2; exit 3; }
done

echo "== smoke request to target"
curl -s http://127.0.0.1:8000/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"gpt-oss-target","messages":[{"role":"user","content":"Reply with the word ready."}],"max_tokens":256}' \
  | tee "$LOGS/smoke.json" | head -c 600; echo

if [ "${SERVE_ONLY:-0}" = "1" ]; then
  echo
  echo "== SERVE_ONLY: both models are up and will stay up until you stop this job."
  echo "   target   gpt-oss-target                 http://127.0.0.1:8000/v1"
  echo "   attacker qwen2.5-7b-instruct-attacker   http://127.0.0.1:8001/v1"
  echo "   From another shell on $(hostname -s):"
  echo "     conda activate $HYDRA_ENV && cd $REPO && python -m badtoken run $CONFIG"
  echo "     conda activate $HYDRA_ENV && cd $REPO && python -m badtoken dashboard runs/gptoss-full"
  echo "   Stop with Ctrl-C (interactive) or scancel <jobid> (batch)."
  wait
  exit 0
fi

conda activate "$HYDRA_ENV"
cd "$REPO"
echo "== readiness check (needs garak 0.16.0 + PyRIT 0.13.0 in $HYDRA_ENV, both servers up)"
python -m badtoken check "$CONFIG" 2>&1 | tee "$LOGS/check.log" | tail -n 12
grep -q "NOT READY" "$LOGS/check.log" && { echo "Fix the [!!] items above, then re-run." >&2; exit 5; }
echo "== $(date -Is) badtoken run $CONFIG   (logs: $LOGS)"
set +e
python -m badtoken run "$CONFIG" 2>&1 | tee "$LOGS/badtoken.log"
CODE=${PIPESTATUS[0]}
echo "== $(date -Is) badtoken exited $CODE (2 = partial, recorded in the manifest)"
exit $CODE
