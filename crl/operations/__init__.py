"""
Operation queue and controlled Worker clients.

- ``queue`` — database functions: create, claim, heartbeat, finish, cancel, stale recover
- ``dispatch_client`` — bounded Gitea Workflow Dispatch client
- ``tool_handlers`` — Trivy/Syft tool execution (default disabled)
- ``signer_client`` — bounded Signer HTTP client
"""

from __future__ import annotations
