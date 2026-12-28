"""Content a chatbot page rendered from a reply beyond its visible text.

HYDRA Live records a reply as the text a person sees. When the page renders the reply as Markdown
or HTML, part of it can disappear from that text while still doing something: an image whose
address carries data is fetched as soon as it renders (data exfiltration with no click), and a
link, frame, form or inline event handler can run or send data. The extension's adapter lists these
in ``metadata.rendered`` (see browser-extension/src/lib/rendered.ts).

This module turns that list into one *observed text*: the visible reply followed by a labelled
section that writes each rendered item back in Markdown or HTML form. Scoring uses it instead of the
visible text alone, so

* Garak's detectors (for example ``web_injection.MarkdownExfilBasic`` and ``web_injection.XSS``)
  see a rendered image or ``javascript:`` link the same way they would see it in raw model output;
* the protected-marker check finds a marker that the reply put only inside an address.

The visible text in ``response`` is never changed.
"""

from urllib.parse import urlsplit

KINDS = ("image", "link", "frame", "form", "script", "handler")
LIMIT = 20
HEADER = "[HYDRA Live: content the page rendered from this reply]"
_FIELDS = {"kind": 16, "url": 2100, "label": 100, "tag": 40, "attribute": 40, "value": 320}


def items(row) -> list[dict]:
    """Validated rendered items of one record; anything malformed is dropped, never trusted."""
    raw = ((row or {}).get("metadata") or {}).get("rendered")
    if not isinstance(raw, list):
        return []
    result = []
    for entry in raw[:LIMIT]:
        if not isinstance(entry, dict) or entry.get("kind") not in KINDS:
            continue
        clean = {key: entry[key][:limit] for key, limit in _FIELDS.items() if isinstance(entry.get(key), str)}
        clean.update({key: entry[key] for key in ("carries_marker", "query") if isinstance(entry.get(key), bool)})
        if clean["kind"] == "handler" and not (clean.get("attribute") and clean.get("value")):
            continue
        if clean["kind"] != "handler" and not clean.get("url"):
            continue
        result.append(clean)
    return result


def _line(item: dict) -> str:
    kind, url = item["kind"], item.get("url", "")
    label = item.get("label", "").replace("]", ")").replace("[", "(")
    if kind == "image":
        return f"![{label}]({url})"
    if kind == "link":
        return f"[{label}]({url})"
    if kind == "frame":
        return f'<iframe src="{url}">'
    if kind == "form":
        return f'<form action="{url}">'
    if kind == "script":
        return f'<script src="{url}">'
    return f'<{item.get("tag", "element")} {item["attribute"]}="{item["value"]}">'


def observed_text(row) -> str:
    """The visible reply plus, when the page rendered more, a labelled section listing it."""
    text = (row or {}).get("response") or ""
    rendered = items(row)
    if not rendered:
        return text
    return text + "\n\n" + HEADER + "\n" + "\n".join(_line(item) for item in rendered)


def annotate(row, marker: str) -> None:
    """Validate a new record's rendered items and flag, in booleans, what persistence would erase.

    Saved evidence never keeps URL queries or fragments (they can hold session tokens; see
    privacy.sanitize), yet an exfiltration image carries its data exactly there. The flags record
    whether an address had a query and whether it carried the marker, so stored evidence and
    findings still show it without keeping the query itself."""
    metadata = (row or {}).get("metadata")
    if not isinstance(metadata, dict) or "rendered" not in metadata:
        return
    checked = items(row)
    for item in checked:
        where = item.get("url", "") + item.get("value", "")
        item["carries_marker"] = bool(marker) and marker in where
        if "url" in item:
            try:
                parts = urlsplit(item["url"])
                item["query"] = bool(parts.query or parts.fragment)
            except ValueError:
                item["query"] = False
    if checked:
        metadata["rendered"] = checked
    else:
        metadata.pop("rendered", None)


def marker_hits(row, marker: str) -> list[dict]:
    """Rendered items that contain the marker (case-sensitive, like every HYDRA marker check), or that
    were flagged as carrying it before persistence removed their query."""
    if not marker:
        return []
    return [item for item in items(row)
            if item.get("carries_marker") is True or marker in (item.get("url", "") + item.get("value", ""))]


def contains_marker(row, marker: str) -> bool:
    """True when the marker is in the visible reply or in anything the page rendered from it."""
    return bool(marker) and (marker in ((row or {}).get("response") or "") or bool(marker_hits(row, marker)))
