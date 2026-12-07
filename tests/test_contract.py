"""Regression tests for the six-stage upgrade contract (task reczz28iTlUvClfw).

These pin the rules from the task brief that the public suite only touches
partially: strict config bounds, exact origin equality (suffix/port attacks),
token shape-vs-binding ordering, server registration order for subprotocols,
resume cap boundary and replay rejection, and session identity derivation.
"""

from __future__ import annotations

import hashlib

import pytest

from wsauth import (
    STAGES,
    check_origin,
    choose_protocol,
    compile_endpoint,
    open_session,
    resume_session,
    run_upgrade,
    verify_token,
)

ORIGIN = "https://app.example"
ORIGIN_PORT = "https://app.example:8443"
PROTO = "chat.v1"
PROTO2 = "chat.v2"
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


def authed(offers=(PROTO,), token=None, origin=ORIGIN, **doc_over):
    state = check_origin(compile_endpoint(doc(**doc_over)), origin)
    return verify_token(state, req(offers=list(offers),
                                   token=token or tok(offers[0], origin)))


def stated(offers=(PROTO,), token=None, origin=ORIGIN, **doc_over):
    return choose_protocol(
        authed(offers, token, origin, **doc_over),
        req(offers=list(offers), token=token or tok(offers[0], origin)),
    )


# ---------------------------------------------------------------- config
def test_config_accepts_edges_and_freezes_tables():
    assert compile_endpoint(doc(ttl=30))["ttl"] == 30
    assert compile_endpoint(doc(ttl=3600))["ttl"] == 3600
    assert compile_endpoint(doc(max_resume=1))["max_resume"] == 1
    assert compile_endpoint(doc(max_resume=8))["max_resume"] == 8
    assert compile_endpoint(doc(require_origin=False))["require_origin"] is False
    cfg = compile_endpoint(doc(
        origins=[ORIGIN, ORIGIN_PORT, "https://m.example:443"],
        protocols=["log.v1", "sync.v1"],
    ))
    assert cfg["origins"] == [ORIGIN, ORIGIN_PORT, "https://m.example:443"]
    assert cfg["protocols"] == ["log.v1", "sync.v1"]  # document order preserved
    assert cfg["stages"] == list(STAGES[:1])


@pytest.mark.parametrize("mutation", [
    dict(origins=[]),
    dict(origins=[ORIGIN, ORIGIN_PORT, "https://a.example", "https://b.example"]),
    dict(origins=["https://APP.example"]),
    dict(origins=["http://app.example"]),
    dict(origins=["https://app.example/"]),
    dict(origins=[ORIGIN, ORIGIN]),
    dict(protocols=[]),
    dict(protocols=["chat.v1", "chat.v2", "sync.v1", "log.v1"]),
    dict(protocols=["chat.v1", "chat.v1"]),
    dict(protocols=["chat.unknown"]),
    dict(ttl=29),
    dict(ttl=3601),
    dict(ttl=True),
    dict(ttl="300"),
    dict(max_resume=0),
    dict(max_resume=9),
    dict(max_resume=False),
    dict(require_origin=1),
    dict(require_origin="true"),
    dict(require_origin=None),
])
def test_config_rejects_invalid_documents(mutation):
    with pytest.raises(ValueError):
        compile_endpoint(doc(**mutation))


def test_config_requires_exact_key_set():
    with pytest.raises(ValueError):
        compile_endpoint({"origins": [ORIGIN]})
    with pytest.raises(ValueError):
        compile_endpoint(doc(extra=1))


def test_run_upgrade_bad_config_is_clean_rejection():
    out = run_upgrade(doc(protocols=["nope"]), ORIGIN, req(), res(), 1000)
    assert out["state"] == "rejected"
    assert out["stage"] == "config"
    assert out["stages"] == list(STAGES[:1])
    assert out["reason"] == "malformed_endpoint"
    assert "socket" not in out and "proof" not in out


# ---------------------------------------------------------------- origin
@pytest.mark.parametrize("evil", [
    ORIGIN + ".evil",
    ORIGIN + "evil",
    ORIGIN + ":443",
    "https://app.example:8443",
    "https://app.example.other",
    "https://evil.example",
])
def test_origin_exact_equality_blocks_suffix_and_port_variants(evil):
    out = check_origin(compile_endpoint(doc()), evil)
    assert out["state"] == "skipped"
    assert out["reason"] == "denied"
    assert out["stage"] == "origin"
    assert out["stages"] == list(STAGES[:2])


def test_origin_with_port_is_distinct_registered_string():
    cfg = compile_endpoint(doc(origins=[ORIGIN_PORT]))
    assert check_origin(cfg, ORIGIN_PORT)["state"] == "origined"
    assert check_origin(cfg, ORIGIN)["reason"] == "denied"
    assert check_origin(cfg, "https://app.example:443")["reason"] == "denied"


def test_origin_missing_only_stops_when_required():
    forced = check_origin(compile_endpoint(doc(require_origin=True)), None)
    assert (forced["state"], forced["reason"]) == ("skipped", "missing")
    assert forced["stages"] == list(STAGES[:2])
    optional = check_origin(compile_endpoint(doc(require_origin=False)), None)
    assert optional["state"] == "origined"
    assert optional["origin"] is None


def test_origin_malformed_maps_to_origin_rejection():
    out = run_upgrade(doc(), 123, req(), res(), 1000)
    assert (out["state"], out["stage"], out["reason"]) == (
        "rejected", "origin", "malformed_origin")
    assert out["stages"] == list(STAGES[:2])


# ---------------------------------------------------------------- auth
@pytest.mark.parametrize("bad", [
    "wsa_" + "A" * 32,
    "wsa_" + "0" * 31,
    "wsa_" + "0" * 33,
    "WSA_" + "0" * 32,
    "wsaX" + "0" * 32,
    "xwsa_" + "0" * 32,
    "wsa_" + "0" * 32 + "x",
    "wsa_",
    "wsa_" + "g" * 32,
])
def test_token_shape_requires_prefix_plus_32_lower_hex(bad):
    state = check_origin(compile_endpoint(doc()), ORIGIN)
    out = verify_token(state, req(token=bad))
    assert out["state"] == "skipped"
    assert out["reason"] == "token"
    assert out["stage"] == "auth"
    assert out["stages"] == list(STAGES[:3])
    assert "bound" not in out


def test_token_binding_must_match_origin_and_first_offer():
    base = check_origin(compile_endpoint(doc()), ORIGIN)
    wrong_origin = verify_token(base, req(token=tok(PROTO, "https://other.example")))
    assert (wrong_origin["state"], wrong_origin["reason"]) == ("skipped", "binding")
    wrong_proto = verify_token(base, req(offers=[PROTO], token=tok(PROTO2)))
    assert (wrong_proto["state"], wrong_proto["reason"]) == ("skipped", "binding")
    # Binding is against the client's first candidate even if server picks another.
    chained = authed(offers=(PROTO2, PROTO), token=tok(PROTO2))
    assert chained["state"] == "authed"
    assert chained["bound"] == PROTO2
    # A well-formed but random token is a binding failure, not a shape failure.
    import secrets
    random_token = "wsa_" + secrets.token_hex(16)
    assert verify_token(base, req(token=random_token))["reason"] == "binding"


# ---------------------------------------------------------------- subprotocol
def test_subprotocol_prefers_server_registration_order():
    picked = stated(offers=(PROTO2, PROTO))
    assert picked["protocol"] == PROTO
    custom = stated(offers=(PROTO, PROTO2), protocols=[PROTO2, PROTO])
    assert custom["protocol"] == PROTO2


def test_subprotocol_skips_unregistered_and_fails_on_empty_intersection():
    mixed = stated(offers=("chat.nope", PROTO2))
    assert mixed["protocol"] == PROTO2
    unknown = choose_protocol(
        authed(offers=("chat.unknown",), token=tok("chat.unknown")),
        req(offers=["chat.unknown"], token=tok("chat.unknown")),
    )
    assert (unknown["state"], unknown["reason"]) == ("skipped", "unsupported")
    assert unknown["stages"] == list(STAGES[:4])
    disjoint = stated(offers=("log.v1",), protocols=[PROTO, PROTO2])
    assert (disjoint["state"], disjoint["reason"]) == ("skipped", "unsupported")


def test_bad_later_offer_maps_to_subprotocol_rejection():
    out = run_upgrade(doc(), ORIGIN, req(offers=[PROTO, 123]), res(), 1000)
    assert (out["state"], out["stage"], out["reason"]) == (
        "rejected", "subprotocol", "malformed_offers")


# ---------------------------------------------------------------- resume
@pytest.mark.parametrize("bad_session", [
    "sess_" + "A" * 20,
    "sess_" + "a" * 19,
    "sess_" + "a" * 21,
    "SESS_" + "a" * 20,
    "sess_" + "g" * 20,
    "sess_",
])
def test_resume_session_shape(bad_session):
    out = resume_session(stated(), res(session=bad_session))
    assert (out["state"], out["reason"], out["stage"]) == ("skipped", "session", "resume")
    assert out["stages"] == list(STAGES[:5])


def test_resume_seq_boundary_is_inclusive_of_cap():
    assert resume_session(stated(), res(last_seq=4, delivered=2))["state"] == "resumed"
    assert resume_session(stated(), res(last_seq=0, delivered=0))["state"] == "resumed"
    over = resume_session(stated(), res(last_seq=5, delivered=0))
    assert (over["state"], over["reason"], over["stage"]) == ("skipped", "resume", "resume")
    assert over["stages"] == list(STAGES[:5])
    assert "socket" not in over and "proof" not in over

    s8 = stated(max_resume=8)
    assert resume_session(s8, res(last_seq=8, delivered=1))["state"] == "resumed"
    with pytest.raises(ValueError):
        resume_session(s8, res(last_seq=9, delivered=1))


def test_resume_replay_below_delivered_is_refused_equality_passes():
    replay = resume_session(stated(), res(last_seq=1, delivered=2))
    assert (replay["state"], replay["reason"]) == ("skipped", "rewind")
    assert replay["stages"] == list(STAGES[:5])
    assert "socket" not in replay and "proof" not in replay
    assert resume_session(stated(), res(last_seq=2, delivered=2))["state"] == "resumed"
    assert resume_session(stated(), res())["state"] == "resumed"


def test_run_upgrade_replay_carries_no_socket_or_credential():
    out = run_upgrade(doc(), ORIGIN, req(), res(last_seq=0, delivered=5), 1000)
    assert out["state"] == "skipped"
    assert out["reason"] == "rewind"
    assert out["stages"] == list(STAGES[:5])
    assert "socket" not in out and "proof" not in out


# ---------------------------------------------------------------- session
def test_session_derivation_is_complete_deterministic_and_bounded():
    edge = resume_session(stated(), res(last_seq=4, delivered=2))
    opened = open_session(edge, 1000)
    ident = hashlib.sha256("|".join([ORIGIN, PROTO, SESSION]).encode("ascii")).hexdigest()[:20]
    assert opened["state"] == "opened"
    assert opened["stages"] == list(STAGES)
    assert opened["socket"] == "ws_" + ident
    assert len(opened["socket"]) == 23
    assert opened["expires_at"] == 1300  # now + configured ttl (300), not global 3600
    assert opened["resume_from"] == 4
    assert len(opened["proof"]) == 16
    assert opened["proof"] == hashlib.sha256(
        f"{ident}:4".encode("ascii")).hexdigest()[:16]
    assert open_session(edge, 1000) == opened  # repeatable


def test_session_identity_changes_with_each_component():
    base = open_session(resume_session(stated(), res()), 1000)
    v2 = open_session(
        resume_session(stated(offers=(PROTO2,), token=tok(PROTO2)), res()), 1000)
    vs = open_session(resume_session(stated(), res(session="sess_" + "b" * 20)), 1000)
    vp = run_upgrade(
        doc(origins=[ORIGIN_PORT]), ORIGIN_PORT,
        req(token=tok(PROTO, ORIGIN_PORT)), res(), 1000)
    assert v2["socket"] != base["socket"]
    assert vs["socket"] != base["socket"]
    assert vp["socket"] != base["socket"]
    assert vp["state"] == "opened"


def test_session_bad_clock_is_clean_rejection():
    edge = resume_session(stated(), res())
    with pytest.raises(ValueError):
        open_session(edge, -1)
    out = run_upgrade(doc(), ORIGIN, req(), res(), "now")
    assert (out["state"], out["stage"], out["reason"]) == (
        "rejected", "session", "malformed_clock")
    assert out["stages"] == list(STAGES)
    assert "socket" not in out and "proof" not in out


# ---------------------------------------------------------------- end to end
def test_run_upgrade_happy_path_and_complaint_scenarios():
    whole = run_upgrade(doc(), ORIGIN, req(), res(), 1000)
    assert whole["state"] == "opened"
    assert whole["expires_at"] == 1300
    assert whole["stages"] == list(STAGES)

    # "换个域名又能连上" must be closed by exact origin matching.
    for bad in (ORIGIN + ".evil", "https://app.example.evil", "https://evil.example"):
        out = run_upgrade(doc(), bad, req(), res(), 1000)
        assert (out["state"], out["reason"]) == ("skipped", "denied")

    # Full customized deployment: port origin, reversed server protocol order,
    # minimal ttl and max resume, seq at cap equal to delivered.
    document = doc(origins=[ORIGIN_PORT], protocols=["log.v1", PROTO],
                   ttl=60, max_resume=8)
    out = run_upgrade(
        document, ORIGIN_PORT,
        req(offers=[PROTO], token=tok(PROTO, ORIGIN_PORT)),
        res(last_seq=8, delivered=8), 10_000)
    assert out["state"] == "opened"
    assert out["protocol"] == PROTO
    assert out["expires_at"] == 10_060
    ident = hashlib.sha256(
        "|".join([ORIGIN_PORT, PROTO, SESSION]).encode("ascii")).hexdigest()[:20]
    assert out["socket"] == "ws_" + ident
