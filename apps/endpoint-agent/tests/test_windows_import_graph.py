"""The Windows entry point's import graph must load where POSIX-only APIs do not exist.

The frozen Windows service runs scripts/windows/runtime_entry.py -> hawk_endpoint_agent.__main__. Windows' standard
library has no socketserver.UnixStreamServer, no socket.AF_UNIX and no fcntl, pwd, grp, termios or resource modules.
This runs the imports in a fresh interpreter with those removed, so a module-level use of one of them fails here on
Linux and macOS instead of only on a Windows runner (or on a customer's computer).
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

PRELUDE = textwrap.dedent(
    """
    import socket, socketserver, sys
    for name in ("UnixStreamServer", "UnixDatagramServer", "ThreadingUnixStreamServer",
                 "ThreadingUnixDatagramServer", "ForkingUnixStreamServer", "ForkingUnixDatagramServer"):
        if hasattr(socketserver, name):
            delattr(socketserver, name)
    if hasattr(socket, "AF_UNIX"):
        delattr(socket, "AF_UNIX")
    for name in ("fcntl", "pwd", "grp", "termios", "resource"):
        sys.modules.pop(name, None)
        sys.modules[name] = None  # import raises ImportError, as on Windows
    """
)

ENTRY_MODULES = (
    "hawk_endpoint_agent.__main__",
    "hawk_endpoint_agent.runner",
    "hawk_endpoint_agent.enroll",
    "hawk_endpoint_agent.ipc.control_server",
    "hawk_endpoint_agent.resource_governor",
    "hawk_endpoint_agent.windows.msi_bootstrap",
    "hawk_endpoint_agent.windows.service",
    "hawk_endpoint_agent.windows.kernel_channel",
    "hawk_endpoint_agent.auth.windows_tpm",
)


def _run(code: str, home: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", "-c", PRELUDE + code],
        capture_output=True,
        text=True,
        timeout=120,
        # Windows resolves ~ from USERPROFILE (SYSTEM has one); with pwd gone, HOME stands in for it here.
        env={**os.environ, "PYTHONPATH": str(SRC), "HOME": home},
    )


def test_entry_point_imports_without_posix_only_apis(tmp_path):
    code = "import importlib, sys\nsys.path.insert(0, %r)\n" % str(SRC)
    code += "".join(f"importlib.import_module({name!r})\n" for name in ENTRY_MODULES)
    code += "print('imported')\n"
    result = _run(code, str(tmp_path))
    assert result.returncode == 0, result.stderr[-4000:]
    assert "imported" in result.stdout


def test_control_socket_refuses_cleanly_and_resource_sampling_works(tmp_path):
    code = textwrap.dedent(
        f"""
        import errno, sys
        sys.path.insert(0, {str(SRC)!r})
        from hawk_endpoint_agent.ipc import control_server
        from hawk_endpoint_agent.resource_governor import ResourceGovernor
        assert control_server.UNIX_SOCKETS_AVAILABLE is False
        class Config:
            ipc_socket_path = "/nonexistent/agent.sock"
        server = control_server.ControlSocketServer(Config(), dispatcher=None)
        try:
            server.start()
        except OSError as exc:
            assert exc.errno == errno.EAFNOSUPPORT, exc
        else:
            raise AssertionError("start() must refuse without Unix sockets")
        sample = ResourceGovernor().sample(active=False)
        assert sample.rss_mb >= 0
        print("ok")
        """
    )
    result = _run(code, str(tmp_path))
    assert result.returncode == 0, result.stderr[-4000:]
    assert "ok" in result.stdout

