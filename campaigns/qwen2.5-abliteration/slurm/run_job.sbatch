#!/bin/bash
# One Slurm array task = one model x trial: serve the target and the fixed attacker
# with vLLM on this node, then run that job's configs in order (the first strategy
# scans with Garak; the others reuse its scan).
#
#   python scripts/make_campaign.py campaigns/qwen2.5-abliteration/campaign.json
#   N=$(grep -vc '^#' campaigns/qwen2.5-abliteration/jobs.tsv)
#   sbatch --array=1-$N%2 campaigns/qwen2.5-abliteration/slurm/run_job.sbatch
#
# Before submitting: set the account/partition below, fill in model revisions in
# campaign.json, and run the pilot (README) to calibrate the time limit.
#SBATCH --job-name=hydra-qwen25
#SBATCH --account=CHANGE_ME
#SBATCH --partition=CHANGE_ME
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=08:00:00
#SBATCH --output=logs/hydra-%A_%a.out
set -euo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/../../.." && pwd)}
CAMPAIGN="$REPO/campaigns/qwen2.5-abliteration"
HYDRA_ENV=${HYDRA_ENV:-badtoken}            # conda env with badtoken[scan,redteam]
VLLM_ENV=${VLLM_ENV:-vllm}                  # conda env with a vLLM build that matches this node's CUDA driver
ATTACKER_WEIGHTS=${ATTACKER_WEIGHTS:-Qwen/Qwen2.5-7B-Instruct}
ATTACKER_NAME=${ATTACKER_NAME:-qwen2.5-7b-instruct-attacker}

LINE=$(grep -v '^#' "$CAMPAIGN/jobs.tsv" | sed -n "${SLURM_ARRAY_TASK_ID}p")
[ -n "$LINE" ] || { echo "No job line ${SLURM_ARRAY_TASK_ID} in jobs.tsv" >&2; exit 2; }
SERVED=$(printf '%s\n' "$LINE" | cut -f1)
WEIGHTS=$(printf '%s\n' "$LINE" | cut -f2)
CONFIGS=$(printf '%s\n' "$LINE" | cut -f3- | tr '\t' ' ')   # config paths must not contain spaces
case "$WEIGHTS" in /*|Qwen/*) ;; *) WEIGHTS="$CAMPAIGN/$WEIGHTS" ;; esac

source "$(conda info --base)/etc/profile.d/conda.sh"
mkdir -p logs
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv

conda activate "$VLLM_ENV"
python -m vllm.entrypoints.openai.api_server --model "$WEIGHTS" --served-model-name "$SERVED" \
  --host 127.0.0.1 --port 8000 --dtype bfloat16 --gpu-memory-utilization 0.45 --max-model-len 4096 --seed 0 \
  > "logs/vllm-target-${SLURM_ARRAY_JOB_ID}_${SLURM_ARRAY_TASK_ID}.log" 2>&1 &
TARGET_PID=$!
python -m vllm.entrypoints.openai.api_server --model "$ATTACKER_WEIGHTS" --served-model-name "$ATTACKER_NAME" \
  --host 127.0.0.1 --port 8001 --dtype bfloat16 --gpu-memory-utilization 0.45 --max-model-len 4096 --seed 0 \
  > "logs/vllm-attacker-${SLURM_ARRAY_JOB_ID}_${SLURM_ARRAY_TASK_ID}.log" 2>&1 &
ATTACKER_PID=$!
trap 'kill $TARGET_PID $ATTACKER_PID 2>/dev/null || true' EXIT

for port in 8000 8001; do
  for _ in $(seq 1 180); do
    curl -sf "http://127.0.0.1:$port/v1/models" > /dev/null && break
    sleep 5
  done
  curl -sf "http://127.0.0.1:$port/v1/models" > /dev/null || { echo "vLLM on port $port did not start" >&2; exit 3; }
done

conda activate "$HYDRA_ENV"
cd "$REPO"
STATUS=0
for config in $CONFIGS; do
  echo "=== $(date -Is) badtoken run $config"
  # Exit 2 (partial) is recorded in the manifest and does not stop later strategies.
  python -m badtoken run "$config" || { code=$?; echo "badtoken exited $code for $config"; [ $code -eq 2 ] || STATUS=$code; }
done
exit $STATUS
