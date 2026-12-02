"""ARTEX Model Context Protocol (MCP) server package."""

from artex_mcp.client import ArtexAPIError, ArtexClient

__all__ = ["ArtexAPIError", "ArtexClient", "__version__"]
__version__ = "0.1.0"
