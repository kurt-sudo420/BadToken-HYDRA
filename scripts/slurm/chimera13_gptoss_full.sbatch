#!/bin/bash
# Batch version of scripts/chimera13_gptoss_full.sh: a full HYDRA scan
# (Garak, all probes + PyRIT with adaptive attacks) against gpt-oss on chimera13.
#
# Submit from the repository root:
#   mkdir -p logs                     # Slurm needs this to exist before submitting
#   sbatch scripts/slurm/chimera13_gptoss_full.sbatch
#
# Override anything without editing this file:
#   sbatch --export=ALL,ATTACKER_WEIGHTS=huihui-ai/Llama-3.2-3B-Instruct-abliterated \
#          scripts/slurm/chimera13_gptoss_full.sbatch
#
# Check on it:  squeue --me        Follow it:  tail -f logs/hydra-<jobid>.out
# Cancel it:    scancel <jobid>    (the launcher's EXIT trap stops both vLLM servers)
#
# Before the first submit:
#   1. Set --partition below (run `sinfo -N -n chimera13 -o "%P %N %G %t"` to list it).
#   2. Confirm --account: aicore is the standard one; cs_daniel.haehn (QOS pomplun)
#      and pi_daniel.haehn (QOS scavenger) are the alternatives.
#   3. Confirm the time limit fits the QOS: `sacctmgr show qos aicore format=Name,MaxWall`.
#      The config allows Garak 12h + PyRIT 24h, so 36h is the worst case. Lower
#      garak.timeout / pyrit.timeout in the config if the QOS caps below that.
#SBATCH --job-name=hydra-gptoss
#SBATCH --account=aicore
#SBATCH --partition=CHANGE_ME
#SBATCH --nodelist=chimera13
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=36:00:00
#SBATCH --output=logs/hydra-%j.out
#SBATCH --error=logs/hydra-%j.err
#SBATCH --mail-type=END,FAIL
set -euo pipefail

# One GPU by default: both models share the card (target 45%, attacker 40%).
# That is comfortable on an 80 GB card. On a 40 GB card either use a ~3B attacker
#   sbatch --export=ALL,ATTACKER_WEIGHTS=<3B model> ...
# or give each model its own card: change --gres above to gpu:2 and uncomment:
# export TARGET_GPU=0 ATTACKER_GPU=1 TARGET_MEM=0.90 ATTACKER_MEM=0.90

REPO=${REPO:-${SLURM_SUBMIT_DIR:-$PWD}}
cd "$REPO"
mkdir -p logs

echo "== job ${SLURM_JOB_ID:-local} on $(hostname -s), submitted from $REPO"
echo "== $(date -Is) starting"
# The launcher does preflight (driver gate, GPU size), serves both models,
# runs `badtoken check`, then the scan. Exit 2 means partial, recorded in the manifest.
bash scripts/chimera13_gptoss_full.sh
CODE=$?
echo "== $(date -Is) finished with exit $CODE"
exit $CODE
