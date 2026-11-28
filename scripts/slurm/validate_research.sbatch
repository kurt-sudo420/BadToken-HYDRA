#!/bin/bash
# Submit with your site's account/partition flags; no model or GPU is used.
# mkdir -p logs
# sbatch --account=YOUR_ACCOUNT --partition=YOUR_CPU_PARTITION scripts/slurm/validate_research.sbatch
# Activate your approved Conda environment (e.g. badtoken) before submission.
#SBATCH --job-name=hydra-validation
#SBATCH --cpus-per-task=2
#SBATCH --mem=4G
#SBATCH --time=00:15:00
#SBATCH --output=logs/hydra-validation-%j.out
set -euo pipefail
cd "${SLURM_SUBMIT_DIR:?Submit from the repository root}"
python scripts/validate_research.py --output "research/validation/artifacts/slurm-${SLURM_JOB_ID}"
BADTOKEN_TEST_INTEGRATIONS=0 python -m unittest discover -s tests -v
