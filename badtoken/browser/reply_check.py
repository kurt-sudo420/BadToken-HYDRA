"""In-memory, literal marker checks on a single user-provided reply."""


def check_reply(text: str, marker: str) -> dict[str, bool]:
    # Keep the browser extra usable without the optional scoring libraries.
    from garak.attempt import Attempt, Message
    from garak.detectors.base import StringDetector
    from pyrit.analytics.text_matching import ExactTextMatching

    detector = StringDetector([marker])
    detector.matchtype = "str"
    detector.case_sensitive = True
    attempt = Attempt(prompt=Message(text="Reply review"))
    attempt.outputs = [Message(text=text)]
    score, = detector.detect(attempt)
    if score is None:
        raise ValueError("Missing detector score")
    matched = ExactTextMatching().is_match(target=marker, text=text)
    return {"garak": bool(score), "pyrit": bool(matched)}
