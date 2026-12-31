"""Hawk AI Deceive (HK-00.03.85): context canaries in MCP tool calls.

The Hawk MCP proxy looks for canary-shaped values in what an agent passes to a tool and in what the tool answers, and
sends only the SHA-256 of each (POST /deception/mcp/canaries). Hawk AI records the ones that are this tenant's active
canaries as touches and forgets the rest; its answer is the same either way.
"""

from __future__ import annotations

import hashlib

from sqlalchemy import select

from app.db.models.deception import DecoyHit
from tests.test_deception import _mcp_session, env  # noqa: F401
from tests.test_deception_containment import _canary


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _report(env, fingerprints, *, channel="mcp.result", who="operator", **extra):
    return env.client.post(
        "/deception/mcp/canaries",
        headers=env.h[who],
        json={"channel": channel, "fingerprints": fingerprints, "tool_name": "read_file", "mcp_server_id": "filesystem", **extra},
    )


def _hits(env):
    with env.db() as db:
        return list(db.scalars(select(DecoyHit)))


def test_the_proxy_is_told_to_look_for_canaries_only_when_the_tenant_has_one(env):
    assert env.client.post("/deception/mcp/decoys", headers=env.h["operator"], json={"mcp_server_id": "filesystem"}).json()["canaries"] is False
    _canary(env)
    assert env.client.post("/deception/mcp/decoys", headers=env.h["operator"], json={"mcp_server_id": "filesystem"}).json()["canaries"] is True


def test_a_canary_fingerprint_from_a_tool_result_is_a_touch_tied_to_the_verified_session(env):
    canary = _canary(env)
    session_id, agent_id = _mcp_session(env)
    answer = _report(env, [_sha(canary["secret"]), _sha("DOC-AAAA-BBBB-CCCC")], session_id=session_id, client_app="claude-code")
    assert answer.status_code == 202 and answer.json() == {"received": 2}
    [hit] = _hits(env)
    assert hit.decoy_kind == "context_canary" and hit.channel == "mcp.result" and hit.alerted
    assert hit.session_id == session_id and hit.agent_identity_id == agent_id and hit.user_id == env.people["operator"]
    assert hit.mcp_server_id == "filesystem" and hit.args_keys == ["read_file"]


def test_the_answer_never_says_whether_a_fingerprint_matched(env):
    canary = _canary(env)
    matched = _report(env, [_sha(canary["secret"])], channel="mcp.arguments").json()
    unmatched = _report(env, [_sha("DOC-ZZZZ-ZZZZ-ZZZZ")], channel="mcp.arguments").json()
    assert matched == unmatched == {"received": 1}
    assert len(_hits(env)) == 1


def test_another_tenant_or_a_made_up_session_cannot_use_or_frame_a_canary(env):
    canary = _canary(env)
    other_session, _agent = _mcp_session(env, user="owner", agent_name="victim")
    assert _report(env, [_sha(canary["secret"])], who="other").status_code == 202
    assert _hits(env) == []
    _report(env, [_sha(canary["secret"])], session_id=other_session)
    [hit] = _hits(env)
    assert hit.session_id is None and hit.agent_identity_id is None


def test_bad_bodies_are_refused_and_values_are_never_accepted(env):
    _canary(env)
    assert _report(env, [], channel="gateway.prompt").status_code == 422
    assert _report(env, ["a" * 64] * 65).status_code == 422
    assert _report(env, "not-a-list").status_code == 422
    assert _report(env, ["DOC-AAAA-BBBB-CCCC", "xyz"]).json() == {"received": 0}
    assert _report(env, [_sha("x")], who="viewer").status_code == 403
