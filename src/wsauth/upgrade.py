"""WebSocket upgrade authorization.

Six ordered stages: config, origin, auth, subprotocol, resume, session.
The token is bound to the origin and to the first offered subprotocol, so a
token minted for one channel cannot open another.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid upgrade request"
STAGES = ("config", "origin", "auth", "subprotocol", "resume", "session")
PROTOCOLS = ("chat.v1", "chat.v2", "sync.v1", "log.v1")
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9](:[0-9]{1,5})?$")
TOKEN = re.compile(r"^wsa_[0-9a-f]{32}$")
SESSION = re.compile(r"^sess_[0-9a-f]{20}$")
MAX_PROTOCOLS = 3
MAX_OFFERS = 3
MIN_TTL = 30
MAX_TTL = 3600
MAX_RESUME = 8


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the stage order, protocol registry and numeric bounds."""
    return {
        "stages": list(STAGES),
        "protocols": list(PROTOCOLS),
        "ttl": [MIN_TTL, MAX_TTL],
        "resume": [0, MAX_RESUME],
        "offers": [1, MAX_OFFERS],
    }


def compile_endpoint(document):
    """Validate one endpoint document and freeze its tables."""
    raw = _exact(
        document,
        ("origins", "protocols", "ttl", "max_resume", "require_origin"),
    )
    origins = []
    for item in _items(raw["origins"], 1, 3):
        value = _text(item, 96)
        if ORIGIN.match(value) is None or value != value.lower():
            _fail()
        if value in origins:
            _fail()
        origins.append(value)
    protocols = []
    for item in _items(raw["protocols"], 1, MAX_PROTOCOLS):
        if item not in PROTOCOLS or item in protocols:
            _fail()
        protocols.append(item)
    ttl = _int(raw["ttl"], MIN_TTL, MAX_TTL)
    resume = _int(raw["max_resume"], 1, MAX_RESUME)
    if not isinstance(raw["require_origin"], bool):
        _fail()
    return {
        "state": "configured",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "origins": origins,
        "protocols": protocols,
        "ttl": ttl,
        "max_resume": resume,
        "require_origin": raw["require_origin"],
    }


def check_origin(configured, origin):
    """Match the request origin against the endpoint allow-list."""
    if configured.get("state") != "configured":
        return configured
    if origin is None:
        if configured["require_origin"]:
            return _skip("origin", "missing")
        value = None
    else:
        value = _text(origin, 96)
        if ORIGIN.match(value) is None or value != value.lower():
            _fail()
        if value not in configured["origins"]:
            return _skip("origin", "denied")
    state = dict(configured)
    state.update(
        {
            "state": "origined",
            "stage": "origin",
            "stages": list(STAGES[:2]),
            "origin": value,
        }
    )
    return state


def verify_token(origined, request):
    """Check the token shape and its binding to origin and first protocol."""
    if origined.get("state") != "origined":
        return origined
    body = _exact(request, ("offers", "token"))
    token = _text(body["token"], 64)
    if TOKEN.match(token) is None:
        return _skip("auth", "token")
    first = _text(_items(body["offers"], 1, MAX_OFFERS)[0], 32)
    expected = "wsa_" + hashlib.sha256(
        (origined["origin"] + "|" + first).encode("ascii")
    ).hexdigest()[:32]
    if not hmac.compare_digest(token, expected):
        return _skip("auth", "binding")
    state = dict(origined)
    state.update(
        {
            "state": "authed",
            "stage": "auth",
            "stages": list(STAGES[:3]),
            "token": token,
            "bound": first,
        }
    )
    return state


def choose_protocol(authed, request):
    """Pick the first server-preferred protocol the client offered."""
    if authed.get("state") != "authed":
        return authed
    body = _exact(request, ("offers", "token"))
    offers = [_text(item, 32) for item in _items(body["offers"], 1, MAX_OFFERS)]
    offered = set(offers)
    # Server registration order wins; client order cannot override it.
    chosen = next(
        (protocol for protocol in authed["protocols"] if protocol in offered),
        None,
    )
    if chosen is None:
        return _skip("subprotocol", "unsupported")
    state = dict(authed)
    state.update(
        {
            "state": "stated",
            "stage": "subprotocol",
            "stages": list(STAGES[:4]),
            "offers": offers,
            "protocol": chosen,
        }
    )
    return state


def resume_session(stated, resume):
    """Check the resume marker and refuse any rewind of the delivered cursor."""
    if stated.get("state") != "stated":
        return stated
    body = _exact(resume, ("session", "last_seq", "delivered"))
    session = _text(body["session"], 64)
    if SESSION.match(session) is None:
        return _skip("resume", "session")
    last = _int(body["last_seq"], 0, MAX_RESUME)
    delivered = _int(body["delivered"], 0, MAX_RESUME)
    if last > stated["max_resume"]:
        return _skip("resume", "resume")
    if last < delivered:
        return _skip("resume", "rewind")
    state = dict(stated)
    state.update(
        {
            "state": "resumed",
            "stage": "resume",
            "stages": list(STAGES[:5]),
            "session": session,
            "last_seq": last,
            "delivered": delivered,
        }
    )
    return state


def open_session(resumed, now):
    """Derive the socket identity and its expiry."""
    if resumed.get("state") != "resumed":
        return resumed
    stamp = _int(now, 0, 10 ** 9)
    material = "|".join(
        [resumed["origin"], resumed["protocol"], resumed["session"]]
    )
    ident = hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
    expires = stamp + resumed["ttl"]
    proof = hashlib.sha256(
        "{}:{}".format(ident, resumed["last_seq"]).encode("ascii")
    ).hexdigest()[:16]
    return {
        "state": "opened",
        "stage": "session",
        "stages": list(STAGES),
        "allowed": True,
        "socket": "ws_" + ident,
        "origin": resumed["origin"],
        "protocol": resumed["protocol"],
        "session": resumed["session"],
        "resume_from": resumed["last_seq"],
        "proof": proof,
        "expires_at": expires,
    }


def run_upgrade(document, origin, request, resume, now):
    """Drive config, origin, auth, subprotocol, resume and session."""
    try:
        configured = compile_endpoint(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_endpoint")
    try:
        origined = check_origin(configured, origin)
    except (ValueError, TypeError, KeyError):
        return _rejected("origin", "malformed_origin")
    if origined["state"] != "origined":
        return origined
    try:
        authed = verify_token(origined, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("auth", "malformed_request")
    if authed["state"] != "authed":
        return authed
    try:
        stated = choose_protocol(authed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("subprotocol", "malformed_offers")
    if stated["state"] != "stated":
        return stated
    try:
        resumed = resume_session(stated, resume)
    except (ValueError, TypeError, KeyError):
        return _rejected("resume", "malformed_resume")
    if resumed["state"] != "resumed":
        return resumed
    try:
        return open_session(resumed, now)
    except (ValueError, TypeError):
        return _rejected("session", "malformed_clock")