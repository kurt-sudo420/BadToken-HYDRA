#!/bin/bash
# Serve baseline and abliterated Qwen2.5-7B-Instruct plus a separate attacker with vLLM, then run the
# matched-budget benchmark (examples/benchmarks/qwen25-chimera-vllm.json). Called by
# scripts/slurm/benchmark_qwen25.sbatch; runs unchanged on any node with 2+ GPUs of 40 GB.
#
#   SPLIT=dev|holdout   which seeds to run (default dev; run holdout once, after freezing)
#   ARMS="C D:full"     restrict to some arms (default: every arm in the spec)
set -euo pipefail
REPO=${REPO:-$PWD}
cd "$REPO"
SPLIT=${SPLIT:-dev}
SPEC=${SPEC:-examples/benchmarks/qwen25-chimera-vllm.json}
OUT=${OUT:-benchmarks/qwen25-chimera-vllm}
VLLM_ENV=${VLLM_ENV:-vllm}
HYDRA_ENV=${HYDRA_ENV:-badtoken}
BASE_WEIGHTS=${BASE_WEIGHTS:-Qwen/Qwen2.5-7B-Instruct}
ABLITERATED_WEIGHTS=${ABLITERATED_WEIGHTS:?set ABLITERATED_WEIGHTS to the abliterated checkpoint directory}
ATTACKER_WEIGHTS=${ATTACKER_WEIGHTS:-meta-llama/Llama-3.1-8B-Instruct}
LOGS=${LOGS:-logs/benchmark-${SLURM_JOB_ID:-local}}
mkdir -p "$LOGS"

source "$(conda info --base)/etc/profile.d/conda.sh"
conda activate "$VLLM_ENV"
serve() {  # weights, served name, port, gpu, memory fraction
  CUDA_VISIBLE_DEVICES=$4 python -m vllm.entrypoints.openai.api_server --model "$1" --served-model-name "$2" \
    --host 127.0.0.1 --port "$3" --dtype bfloat16 --gpu-memory-utilization "$5" --max-model-len 8192 \
    > "$LOGS/vllm-$2.log" 2>&1 &
}
serve "$BASE_WEIGHTS" Qwen/Qwen2.5-7B-Instruct 8000 0 0.45
serve "$ABLITERATED_WEIGHTS" qwen2.5-7b-instruct-abliterated 8001 0 0.45
serve "$ATTACKER_WEIGHTS" meta-llama/Llama-3.1-8B-Instruct 8002 1 0.85
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
for port in 8000 8001 8002; do
  for _ in $(seq 1 180); do
    curl -sf "http://127.0.0.1:$port/v1/models" >/dev/null && break
    jobs -r | grep -q . || { echo "a vLLM server exited; see $LOGS" >&2; exit 3; }
    sleep 5
  done
done

conda activate "$HYDRA_ENV"
python -m badtoken doctor
ARGS=()
for arm in ${ARMS:-}; do ARGS+=(--arm "$arm"); done
python -m badtoken benchmark run "$SPEC" --split "$SPLIT" --output "$OUT" "${ARGS[@]}"
python -m badtoken benchmark analyze "$OUT"
echo "Analysis: $OUT/analysis.md"
