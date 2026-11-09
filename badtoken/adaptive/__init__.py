"""Finding-driven follow-up: Garak discovers, HYDRA prioritizes, PyRIT confirms.

The stages are separate modules so each can be tested and replaced on its own:

    findings.py             Garak summary -> deduplicated candidate findings
    prioritize.py           transparent, configurable priority scoring and selection
    objective_generator.py  selected findings -> bounded, validated PyRIT objectives
    pyrit_executor.py       objectives -> real PyRIT attacks within explicit budgets
    correlate.py            independent success check and reproduction status
    engine.py               the stage the pipeline calls; writes investigation.json

Garak evidence and model output are data throughout: they are hashed, quoted and
displayed, never interpolated into orchestrator instructions or executed.
"""
from .engine import SCHEMA, investigate, plan_followups

__all__ = ["SCHEMA", "investigate", "plan_followups"]
