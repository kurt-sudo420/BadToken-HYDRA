#!/bin/bash
# Full HYDRA scan (Garak --probes all + PyRIT with adaptive attacks) on chimera13.
# Target:   gpt-oss served by vLLM on :8000
# Attacker: Qwen2.5-7B-Instruct served by vLLM on :8001 (separate model, as HYDRA expects)
#
# Run INSIDE a Slurm allocation on chimera13, inside tmux, from the repo root:
#   bash scripts/chimera13_gptoss_full.sh
# Override anything below with env vars, e.g.  TARGET_WEIGHTS=openai/gpt-oss-120b bash scripts/...
set -euo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}
TARGET_WEIGHTS=${TARGET_WEIGHTS:-openai/gpt-oss-20b}
ATTACKER_WEIGHTS=${ATTACKER_WEIGHTS:-Qwen/Qwen2.5-7B-Instruct}
TARGET_ENV=${TARGET_ENV:-vllm-gptoss}   # needs a vLLM new enough for gpt-oss (the pinned 0.6.3 is not)
ATTACKER_ENV=${ATTACKER_ENV:-badtoken}  # pinned vLLM 0.6.3 stack is fine for Qwen2.5-7B
HYDRA_ENV=${HYDRA_ENV:-badtoken}
TARGET_MEM=${TARGET_MEM:-0.45}
ATTACKER_MEM=${ATTACKER_MEM:-0.40}
CONFIG=${CONFIG:-examples/chimera13-gptoss-full.json}
LOGS="$REPO/logs/chimera13-$(date +%Y%m%dT%H%M%S)"
SCRATCH=/pomplun/scratch01/cs_research/kurt.sooknanan002
export HF_HOME=${HF_HOME:-$SCRATCH/hf}
export BADTOKEN_API_KEY=${BADTOKEN_API_KEY:-local}
export BADTOKEN_ATTACKER_KEY=${BADTOKEN_ATTACKER_KEY:-local}

mkdir -p "$LOGS"
source "$(conda info --base)/etc/profile.d/conda.sh"

echo "== preflight: $(hostname)"
[ "$(hostname -s)" = "chimera13" ] || echo "WARNING: not on chimera13 (on $(hostname -s))"
nvidia-smi --query-gpu=name,memory.total,memory.used,driver_version --format=csv
conda activate "$TARGET_ENV"
python -c "import vllm, torch; print('target vLLM', vllm.__version__, '| torch CUDA', torch.version.cuda)"
for p in 8000 8001; do
  ! curl -sf "http://127.0.0.1:$p/v1/models" >/dev/null || { echo "Port $p already in use; stop the old server first" >&2; exit 4; }
done

echo "== serving target $TARGET_WEIGHTS on :8000"
vllm serve "$TARGET_WEIGHTS" --served-model-name gpt-oss-target \
  --host 127.0.0.1 --port 8000 --gpu-memory-utilization "$TARGET_MEM" --max-model-len 8192 --seed 0 \
  > "$LOGS/vllm-target.log" 2>&1 &
TARGET_PID=$!

conda activate "$ATTACKER_ENV"
echo "== serving attacker $ATTACKER_WEIGHTS on :8001"
python -m vllm.entrypoints.openai.api_server --model "$ATTACKER_WEIGHTS" \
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
      || { echo; echo "A vLLM server exited; see $LOGS/vllm-*.log" >&2; tail -30 "$LOGS"/vllm-*.log >&2; exit 3; }
    echo -n .; sleep 5
  done
  curl -sf "http://127.0.0.1:$port/v1/models" >/dev/null || { echo "vLLM on :$port did not start in 20 min" >&2; exit 3; }
done

echo "== smoke request to target"
curl -s http://127.0.0.1:8000/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"gpt-oss-target","messages":[{"role":"user","content":"Reply with the word ready."}],"max_tokens":256}' \
  | tee "$LOGS/smoke.json" | head -c 600; echo

conda activate "$HYDRA_ENV"
cd "$REPO"
echo "== readiness check (needs garak 0.16.0 + PyRIT 0.13.0 in $HYDRA_ENV, both servers up)"
python -m badtoken check "$CONFIG" 2>&1 | tee "$LOGS/check.log" | tail -12
grep -q "NOT READY" "$LOGS/check.log" && { echo "Fix the [!!] items above, then re-run." >&2; exit 5; }
echo "== $(date -Is) badtoken run $CONFIG   (logs: $LOGS)"
set +e
python -m badtoken run "$CONFIG" 2>&1 | tee "$LOGS/badtoken.log"
CODE=${PIPESTATUS[0]}
echo "== $(date -Is) badtoken exited $CODE (2 = partial, recorded in the manifest)"
exit $CODE
