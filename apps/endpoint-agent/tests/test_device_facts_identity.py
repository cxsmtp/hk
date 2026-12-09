"""The machine's facts in the agent's identity answer (silent rollout of the browser extension): host name, serial
number, OS user and OS, so the extension prefers attested values to what managed policy says."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from hawk_endpoint_agent import identity
from hawk_endpoint_agent.config import AgentConfig
from hawk_endpoint_agent.ipc.control_server import ControlSocketServer

_spec = importlib.util.spec_from_file_location("_hardening", Path(__file__).with_name("test_control_server_hardening.py"))
_hardening = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_hardening)


def test_serial_numbers_per_os(monkeypatch):
    monkeypatch.setattr(identity, "_run", lambda args: "5CD1234XYZ\r\n")
    assert identity.read_serial_number("Windows") == "5CD1234XYZ"
    ioreg = '    |   "IOPlatformSerialNumber" = "C02XG0FDH7JY"\n    |   "IOPlatformUUID" = "x"\n'
    monkeypatch.setattr(identity, "_run", lambda args: ioreg)
    assert identity.read_serial_number("Darwin") == "C02XG0FDH7JY"
    monkeypatch.setattr(identity, "_run", lambda args: "To be filled by O.E.M.\n")
    assert identity.read_serial_number("Windows") is None
    monkeypatch.setattr(identity, "_run", lambda args: "")
    assert identity.read_serial_number("Windows") is None
    assert identity.read_serial_number("Plan9") is None


def test_linux_serial_unreadable_is_none(monkeypatch):
    def refuse(self, *args, **kwargs):
        raise PermissionError("root only")

    monkeypatch.setattr(Path, "read_text", refuse)
    assert identity.read_serial_number("Linux") is None


def test_identity_answer_carries_the_device_facts(tmp_path, monkeypatch):
    monkeypatch.setattr(identity, "_serial_cache", ["SERIAL-42"])
    config = AgentConfig(
        endpoint_id="endpoint-managed-1",
        user_id="user-managed-1",
        user_email="managed@example.com",
        hostname="FIN-LAPTOP-042",
        ipc_socket_path=str(tmp_path / "ipc" / "agent.sock"),
        security_profile="development",
    )
    server = ControlSocketServer(config, _hardening._Dispatcher())
    server.start()
    try:
        response = _hardening._request(
            server.path,
            {"protocol_version": 1, "request_id": "identity-facts", "op": "identity", "serial_number": "spoofed"},
        )
        assert response["ok"] is True
        assert response["hostname"] == "FIN-LAPTOP-042"
        assert response["serial_number"] == "SERIAL-42"
        assert response["os_type"] in {"linux", "macos", "windows"}
        assert response["endpoint_id"] == "endpoint-managed-1"
    finally:
        server.stop()


def test_actor_block_includes_the_serial(monkeypatch):
    monkeypatch.setattr(identity, "_serial_cache", ["SERIAL-7"])
    resolved = identity.resolve_identity(AgentConfig(endpoint_id="e1", hostname="h1"))
    assert resolved.serial_number == "SERIAL-7"
    assert resolved.actor_block()["serial_number"] == "SERIAL-7"
