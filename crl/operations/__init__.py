"""
Operations package — Slice 5 Operation Queue and Controlled Worker.
Slice 6 adds sign-evidence support.

- ``queue`` — database functions: create, claim, heartbeat, finish, cancel, stale recover
- ``dispatch_client`` — bounded Gitea Workflow Dispatch client
- ``tool_handlers`` — Trivy/Syft tool execution (default disabled)
- ``evidence_set`` — evidence set selector and signer request building
- ``signer_client`` — bounded Signer HTTP client
"""

from __future__ import annotations
