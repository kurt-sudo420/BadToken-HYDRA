"""BadToken's public API. Heavy integrations load only when used."""
from .config import load_config
from .pipeline import run_pipeline

# Keep the public API small; optional model/scanner imports happen inside stages.
__version__ = "0.2.0"
__all__ = ["load_config", "run_pipeline"]
