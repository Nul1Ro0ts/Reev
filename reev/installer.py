"""Back-compat import surface: agent installer lives in reev.mcp.installer."""
from .mcp.installer import (
    SERVER_KEY,
    SKILL_BODY,
    SKILL_NAME,
    detect_agents,
    install,
    skill_markdown,
    uninstall,
)

__all__ = ["SERVER_KEY", "SKILL_BODY", "SKILL_NAME", "detect_agents", "install", "skill_markdown", "uninstall"]
