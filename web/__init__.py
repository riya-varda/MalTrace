"""Interactive local web frontend for MalTrace."""

from .server import analyze_bytes, create_server, serve

__all__ = ["analyze_bytes", "create_server", "serve"]
