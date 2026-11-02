"""Route `python -m badtoken` to the shared command-line parser."""
from .cli import main

# Propagate CLI success, partial-result, and failure statuses to the caller.
raise SystemExit(main())
