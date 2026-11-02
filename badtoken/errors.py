"""Exceptions shared by stage adapters and the orchestrator."""


class StageError(RuntimeError):
    """A framework stage failed but produced partial evidence worth keeping."""

    def __init__(self, message, result=None):
        super().__init__(message)
        self.result = result
