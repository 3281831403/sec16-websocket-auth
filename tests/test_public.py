"""Public acceptance tests for WebSocket upgrade authorization."""

from __future__ import annotations

import hashlib

import pytest

from wsauth import (
    STAGES,
    check_origin,
    choose_protocol,
    compile_endpoint,
    open_session,
    profile,
    resume_session,
    run_upgrade,
    verify_token,
)

ORIGIN = "https://app.example"
PROTO = "chat.v1"
SESSION = "sess_" + "a" * 20


def tok(proto=PROTO, origin=ORIGIN):
    return "wsa_" + hashlib.sha256((origin + "|" + proto).encode("ascii")).hexdigest()[:32]


def doc(**over):
    raw = {
        "origins": [ORIGIN],
        "protocols": ["chat.v1", "chat.v2"],
        "ttl": 300,
        "max_resume": 4,
        "require_origin": True,
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {"offers": [PROTO], "token": tok()}
    raw.update(over)
    return raw


def res(**over):
    raw = {"session": SESSION, "last_seq": 2, "delivered": 1}
    raw.update(over)
    return raw


def ready(offers=(PROTO,), token=None, **doc_over):
    state = check_origin(compile_endpoint(doc(**doc_over)), ORIGIN)
    return verify_token(state, req(offers=list(offers), token=token or tok(offers[0])))


def stated(offers=(PROTO,), **doc_over):
    return choose_protocol(ready(offers, **doc_over), req(offers=list(offers), token=tok(offers[0])))


def resumed(**over):
    return resume_session(stated(), res(**over))


def test_endpoint_table_and_protocol_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["ttl"] == [30, 3600] and front["resume"] == [0, 8]
    assert compile_endpoint(doc())["state"] == "configured"

    four = ["chat.v1", "chat.v2", "sync.v1", "log.v1"]
    with pytest.raises(ValueError):
        compile_endpoint(doc(protocols=four))
    assert len(compile_endpoint(doc(protocols=["chat.v1", "chat.v2", "sync.v1"]))["protocols"]) == 3


def test_origin_must_be_a_listed_exact_value():
    state = check_origin(compile_endpoint(doc()), ORIGIN + ".evil")
    assert state["state"] == "skipped" and state["reason"] == "denied"
    assert state["stages"] == list(STAGES[:2])

    missing = check_origin(compile_endpoint(doc()), None)
    assert missing["state"] == "skipped" and missing["reason"] == "missing"


def test_token_shape_is_checked_not_merely_mentioned():
    state = verify_token(check_origin(compile_endpoint(doc()), ORIGIN), req(token="wsa_" + "A" * 32))
    assert state["state"] == "skipped" and state["reason"] == "token"
    assert state["stages"] == list(STAGES[:3])

    good = verify_token(check_origin(compile_endpoint(doc()), ORIGIN), req())
    assert good["state"] == "authed" and good["bound"] == PROTO


def test_offered_protocol_must_be_registered():
    state = choose_protocol(ready(("chat.unknown",)), req(offers=["chat.unknown"], token=tok("chat.unknown")))
    assert state["state"] == "skipped" and state["reason"] == "unsupported"
    assert state["stages"] == list(STAGES[:4])

    picked = stated(("chat.v2", "chat.v1"))
    assert picked["protocol"] == PROTO


def test_resume_boundary_and_session_expiry():
    edge = resume_session(stated(), res(last_seq=4, delivered=2))
    assert edge["state"] == "resumed" and edge["last_seq"] == 4

    opened = open_session(edge, 1000)
    assert opened["state"] == "opened" and opened["stages"] == list(STAGES)
    assert opened["expires_at"] == 1300 and opened["socket"].startswith("ws_")
    assert opened["resume_from"] == 4

    whole = run_upgrade(doc(), ORIGIN, req(), res(), 1000)
    assert whole["state"] == "opened" and whole["expires_at"] == 1300