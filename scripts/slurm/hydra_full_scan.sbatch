#!/bin/bash
# Batch wrapper for scripts/hydra_full_scan.sh — a full HYDRA scan
# (Garak, all probes + PyRIT with adaptive attacks) against gpt-oss.
#
# No node is hardcoded. Pick one at submit time; command-line flags override
# the #SBATCH lines below, so one file covers every node:
#
#   mkdir -p logs                                    # Slurm needs this before submitting
#   sbatch --nodelist=chimera13 scripts/slurm/hydra_full_scan.sbatch
#   sbatch --nodelist=chimera21 scripts/slurm/hydra_full_scan.sbatch
#   sbatch --gres=gpu:2 --nodelist=chimera21 scripts/slurm/hydra_full_scan.sbatch
#
# Which nodes exist and what GPUs they have:
#   sinfo -N -o "%N %P %G %m %t"
#
# Serve the models and hold them up, without running a scan (attach from another
# shell on the same node and drive it by hand):
#   sbatch --export=ALL,SERVE_ONLY=1 --nodelist=chimera21 scripts/slurm/hydra_full_scan.sbatch
#
# Smaller attacker, for a card where both models would not fit comfortably:
#   sbatch --export=ALL,ATTACKER_WEIGHTS=<3B model> scripts/slurm/hydra_full_scan.sbatch
#
# Check: squeue --me   Follow: tail -f logs/hydra-<jobid>.out   Stop: scancel <jobid>
#
# Email instead of watching the queue. BEGIN fires when the job stops pending and
# starts running; TIME_LIMIT_90 warns before Slurm kills it, so a partial run is
# not a surprise. No address is stored here -- pass it at submit:
#   sbatch --mail-user=you@umb.edu ...
# or set it once in ~/.bashrc so every submit picks it up (check `man sbatch`):
#   export SBATCH_MAIL_USER=you@umb.edu
# Cluster mail is often not configured and fails silently -- test it first:
#   sbatch --mail-type=BEGIN,END --mail-user=you@umb.edu --time=00:01:00 \
#          --partition=AICORE_A100 --wrap="sleep 30"
#
# Before the first submit:
#   1. Set --partition below (sinfo lists it per node).
#   2. Confirm --account: aicore is the standard one; cs_daniel.haehn (QOS pomplun)
#      and pi_daniel.haehn (QOS scavenger) are the alternatives.
#   3. Confirm the time limit fits the QOS: sacctmgr show qos aicore format=Name,MaxWall
#      The config allows Garak 12h + PyRIT 24h, so 36h is the worst case.
#SBATCH --job-name=hydra-gptoss
#SBATCH --account=aicore
#SBATCH --partition=CHANGE_ME
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=36:00:00
#SBATCH --output=logs/hydra-%j.out
#SBATCH --error=logs/hydra-%j.err
#SBATCH --mail-type=BEGIN,END,FAIL,TIME_LIMIT_90
set -euo pipefail

# One GPU by default: both models share the card (target 45%, attacker 40%).
# Comfortable on an 80 GB+ card. On a 40 GB card either pass a ~3B attacker, or
# submit with --gres=gpu:2 and give each model its own card by uncommenting:
# export TARGET_GPU=0 ATTACKER_GPU=1 TARGET_MEM=0.90 ATTACKER_MEM=0.90

REPO=${REPO:-${SLURM_SUBMIT_DIR:-$PWD}}
cd "$REPO"
mkdir -p logs

echo "== job ${SLURM_JOB_ID:-local} on $(hostname -s), submitted from $REPO"
echo "== $(date -Is) starting${SERVE_ONLY:+ (SERVE_ONLY)}"
# The launcher does preflight (driver gate, GPU size), serves both models, runs
# `badtoken check`, then the scan. Exit 2 means partial, recorded in the manifest.
CODE=0
bash scripts/hydra_full_scan.sh || CODE=$?
echo "== $(date -Is) finished with exit $CODE"
exit $CODE
