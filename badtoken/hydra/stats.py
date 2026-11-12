"""Small statistics helpers shared by the view and the severity engine."""
import math

Z95 = 1.959963984540054


def wilson(successes, n, z=Z95):
    """95% Wilson score interval as (low, high); None when nothing was evaluated."""
    if not n:
        return None
    p = successes / n
    denominator = 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [max(0.0, (centre - margin) / denominator), min(1.0, (centre + margin) / denominator)]


def rate(numerator, denominator, unit, definition):
    """A rate that always carries its numerator, denominator, unit and definition."""
    return {"numerator": numerator, "denominator": denominator,
            "value": numerator / denominator if denominator else None,
            "ci95": wilson(numerator, denominator), "unit": unit, "definition": definition}
