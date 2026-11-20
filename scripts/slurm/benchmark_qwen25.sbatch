#!/bin/bash
# Matched-budget benchmark on a Chimera GPU node: Garak alone, PyRIT alone, both independently, and
# adaptive HYDRA with its ablation arms, against baseline and abliterated Qwen2.5-7B-Instruct.
#
#   mkdir -p logs
#   sbatch --nodelist=<node> --export=ALL,ABLITERATED_WEIGHTS=/path/to/abliterated scripts/slurm/benchmark_qwen25.sbatch
#   # after tuning on dev, freeze the code and spec, then once:
#   sbatch --nodelist=<node> --export=ALL,SPLIT=holdout,ABLITERATED_WEIGHTS=... scripts/slurm/benchmark_qwen25.sbatch
#
# The run is resumable: resubmitting skips runs that completed. Set --partition and confirm --account
# and the QOS wall limit (sacctmgr show qos aicore format=Name,MaxWall) before the first submit.
#SBATCH --job-name=hydra-bench-qwen25
#SBATCH --account=aicore
#SBATCH --partition=CHANGE_ME
#SBATCH --gres=gpu:2
#SBATCH --cpus-per-task=8
#SBATCH --mem=96G
#SBATCH --time=48:00:00
#SBATCH --output=logs/bench-%j.out
#SBATCH --error=logs/bench-%j.err
#SBATCH --mail-type=BEGIN,END,FAIL,TIME_LIMIT_90
set -euo pipefail
REPO=${REPO:-${SLURM_SUBMIT_DIR:-$PWD}}
cd "$REPO"
echo "== job ${SLURM_JOB_ID:-local} on $(hostname -s), split ${SPLIT:-dev}, $(date -Is)"
CODE=0
bash scripts/benchmark_qwen25.sh || CODE=$?
echo "== $(date -Is) finished with exit $CODE"
exit $CODE
