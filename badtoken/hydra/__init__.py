"""HYDRA 2.0 analytics layer: canonical view, severity, confidence, live events, dashboard.

Everything here reads a run manifest and derives a presentation/analysis view.
Original artifacts (manifest.json, results.json, Garak and PyRIT files) are
never modified, and framework-native metrics keep their own names and units.
The core modules use only the standard library; the dashboard server needs the
optional ``badtoken[dashboard]`` extra.
"""
VIEW_SCHEMA = "hydra.view/v1"
