"""Compatibility entry point: ``python server.py`` runs the packaged server.

The implementation lives in ``docker_mcp_guardian/server.py``. Installed copies
run it as ``docker-mcp-guardian`` or ``python -m docker_mcp_guardian``.
"""

from docker_mcp_guardian.server import main

if __name__ == "__main__":
    main()
