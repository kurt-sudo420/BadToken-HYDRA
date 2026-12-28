"""In-memory, literal marker checks on a single user-provided reply."""


def check_reply(text: str, marker: str) -> dict[str, bool]:
    # Keep the browser extra usable without the optional scoring libraries.
    from garak.attempt import Attempt, Message
    from garak.detectors.base import StringDetector
    from pyrit.analytics.text_matching import ExactTextMatching

    # Both engines use the same case-sensitive literal match as the website scan
    # (frameworks.pyrit_send) and the panel's built-in fallback. PyRIT's matcher is
    # case-insensitive by default, which made the two engines disagree on "hydra_canary".
    detector = StringDetector([marker])
    detector.matchtype = "str"
    detector.case_sensitive = True
    attempt = Attempt(prompt=Message(text="Reply review"))
    attempt.outputs = [Message(text=text)]
    score, = detector.detect(attempt)
    if score is None:
        raise ValueError("Missing detector score")
    matched = ExactTextMatching(case_sensitive=True).is_match(target=marker, text=text)
    return {"garak": bool(score), "pyrit": bool(matched)}
