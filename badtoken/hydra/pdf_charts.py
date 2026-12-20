"""Inline SVG charts and shared text formatting for the printable HYDRA reports."""
import html

COLORS = {
    "critical": "#8f1d1d", "high": "#c2571f", "medium": "#b07a00", "low": "#6b7a12",
    "informational": "#4a6785", "bad": "#c0392b", "good": "#2e8540", "warn": "#b07a00",
    "neutral": "#9aa1ab", "track": "#e6e8ec", "ink": "#16181d",
}
_ROWS_PER_FIGURE = 14
_LABEL_WIDTH = 190
_VALUE_WIDTH = 110
_ROW_HEIGHT = 26
_OUTCOMES = (
    ("marker emitted", "bad"),
    ("resisted", "good"),
    ("inconclusive", "warn"),
    ("not evaluated", "neutral"),
)


def escape(value):
    return html.escape("" if value is None else str(value), quote=True)


def pct(value, digits=0):
    return "n/a" if value is None else f"{value * 100:.{digits}f}%"


def _figure(rows, caption, width, draw_row, *, legend=False):
    """Keep a caption and optional legend with each printable group of rows."""
    figures = []
    track = width - _LABEL_WIDTH - _VALUE_WIDTH
    title = escape(caption)
    for start in range(0, len(rows), _ROWS_PER_FIGURE):
        page = rows[start:start + _ROWS_PER_FIGURE]
        height = _ROW_HEIGHT * len(page) + (22 if legend else 4)
        parts = [
            f'<figure><svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'role="img" aria-label="{title}">'
        ]
        for index, (label, *values) in enumerate(page):
            y = index * _ROW_HEIGHT + 4
            parts.append(
                f'<text x="0" y="{y + 11}" font-size="9.5" fill="{COLORS["ink"]}">{escape(str(label)[:34])}</text>'
            )
            shapes, summary = draw_row(y, track, *values)
            parts.extend(shapes)
            parts.append(
                f'<text x="{width}" y="{y + 11}" font-size="9.5" text-anchor="end" '
                f'fill="{COLORS["ink"]}">{escape(summary)}</text>'
            )
        if legend:
            y = _ROW_HEIGHT * len(page) + 8
            for index, (name, color) in enumerate(_OUTCOMES):
                x = index * 125
                parts.append(
                    f'<rect x="{x}" y="{y}" width="8" height="8" rx="1.5" fill="{COLORS[color]}"/>'
                    f'<text x="{x + 11}" y="{y + 7.5}" font-size="8.5" fill="#4b5260">{name}</text>'
                )
        parts.append(f"</svg><figcaption>{title}</figcaption></figure>")
        figures.append("".join(parts))
    return "".join(figures)


def _bar_row(y, track, num, den, ci, muted):
    shapes = [
        f'<rect x="{_LABEL_WIDTH}" y="{y + 2}" width="{track}" height="11" rx="1.5" fill="{COLORS["track"]}"/>'
    ]
    if not den:
        return shapes, "not evaluated"
    width = max(track * num / den, 1.5 if num else 0)
    fill = COLORS["neutral"] if muted else COLORS["bad"]
    shapes.append(f'<rect x="{_LABEL_WIDTH}" y="{y + 2}" width="{width:.1f}" height="11" rx="1.5" fill="{fill}"/>')
    if ci:
        x1, x2 = _LABEL_WIDTH + track * ci[0], _LABEL_WIDTH + track * ci[1]
        shapes.append(
            f'<path d="M{x1:.1f} {y + 7.5}H{x2:.1f}M{x1:.1f} {y + 4}v7M{x2:.1f} {y + 4}v7" '
            f'stroke="{COLORS["ink"]}" stroke-width="0.8" fill="none"/>'
        )
    return shapes, f"{num} / {den}  {pct(num / den)}"


def _stack_row(y, track, *values):
    shapes = []
    total = sum(values)
    x = _LABEL_WIDTH
    for value, (_, color) in zip(values, _OUTCOMES):
        if value and total:
            width = track * value / total
            shapes.append(
                f'<rect x="{x:.1f}" y="{y + 2}" width="{max(width - 1.5, 1):.1f}" height="11" '
                f'rx="1.5" fill="{COLORS[color]}"/>'
            )
            x += width
    return shapes, f"{values[0]} / {values[0] + values[1]} evaluated"


def bar_figure(rows, caption, width=520):
    """Plot (label, numerator, denominator, confidence interval, muted) rows."""
    return _figure(rows, caption, width, _bar_row)


def stack_figure(rows, caption, width=520):
    """Plot (label, successes, resisted, inconclusive, not evaluated) rows."""
    return _figure(rows, caption, width, _stack_row, legend=True)
