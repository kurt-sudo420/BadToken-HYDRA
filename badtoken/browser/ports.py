"""Loopback ports the extension may connect to. Dependency-free so the launcher can import it
before FastAPI is installed. Keep in step with browser-extension/src/lib/connection.ts and the manifest."""
PORTS = (8766, 8767, 8768, 8769)
