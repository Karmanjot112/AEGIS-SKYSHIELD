"""Authenticated, localhost-first API for AEGIS SKYSHIELD™."""
import hmac
import os
from typing import Literal

from fastapi import FastAPI, Cookie, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aegis.monitor import system_snapshot
from aegis.admin_auth import AdminAuth
from aegis.nodes import heartbeat, list_nodes, verify_signed_heartbeat, enroll_node, revoke_node, node_role_allowed
from aegis.traffic import Detector
from aegis.defense import HostDefense
from aegis.mitigation import recommend
from aegis.cloudflare import account_zones, cloudflare_protection_status
from aegis.notifications import discord_alert
from aegis.waf import inspect_request
from aegis.upstream import upstream_status
from aegis.incidents import list_incidents, record_incident

app = FastAPI(title="AEGIS SKYSHIELD™", version="0.6.0", docs_url=None, redoc_url=None)
detector = Detector(int(os.getenv("AEGIS_RATE_THRESHOLD", "500")))
host_defense = HostDefense()


class AdminLogin(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=12, max_length=1024)
    totp_code: str = Field(min_length=6, max_length=8)


class NodeBeat(BaseModel):
    node_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    role: Literal["master", "slave"] = "slave"
    capabilities: list[str] = Field(default_factory=list, max_length=32)


class NodeEnroll(BaseModel):
    node_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    role: Literal["master", "slave"] = "slave"


class TrafficSample(BaseModel):
    count: int = Field(default=1, ge=1, le=100000)
    source: str = Field(default="aggregate", max_length=128)


@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    length = request.headers.get("content-length")
    if length:
        try:
            if int(length) > 65536:
                return JSONResponse(status_code=413, content={"detail": "Request too large"})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid content length"})
    waf = inspect_request(request.url.path, request.url.query, request.headers.get("user-agent", ""))
    if waf.blocked:
        return JSONResponse(status_code=403, content={"detail": "Request blocked by AEGIS SKYSHIELD™ WAF", "rule_id": waf.rule_id})
    return await call_next(request)


def require_admin(x_aegis_admin: str | None, session_token: str | None = None,
                 csrf_token: str | None = None, require_csrf: bool = False):
    expected = os.getenv("AEGIS_ADMIN_API_TOKEN", "")
    if len(expected) >= 32 and x_aegis_admin and hmac.compare_digest(x_aegis_admin, expected):
        return
    if not session_token:
        raise HTTPException(401, "Administrator login and 2FA session required")
    auth = AdminAuth()
    if not auth.authenticate(session_token, csrf_token, require_csrf=require_csrf):
        raise HTTPException(401, "Administrator login and 2FA session required")


@app.get("/health")
def health():
    return {"status": "ok", "product": "AEGIS SKYSHIELD™", "version": app.version}


@app.post("/api/auth/login")
def admin_login(data: AdminLogin, request: Request, response: Response):
    remote = request.client.host if request.client else "unknown"
    session = AdminAuth().login(data.username, data.password, data.totp_code, remote)
    if not session:
        raise HTTPException(401, "Invalid credentials, 2FA code, or login temporarily throttled")
    response.set_cookie("aegis_session", session["token"], max_age=1800, httponly=True,
                        secure=os.getenv("AEGIS_COOKIE_SECURE", "true").lower() != "false",
                        samesite="strict", path="/")
    return {"authenticated": True, "csrf_token": session["csrf"], "expires_at": session["expires_at"]}


@app.get("/api/auth/me")
def admin_me(aegis_session: str | None = Cookie(default=None)):
    if not AdminAuth().authenticate(aegis_session):
        raise HTTPException(401, "Administrator login required")
    return {"authenticated": True, "product": "AEGIS SKYSHIELD™"}


@app.post("/api/auth/logout")
def admin_logout(response: Response, aegis_session: str | None = Cookie(default=None),
                 x_aegis_csrf: str | None = Header(default=None)):
    auth = AdminAuth()
    if not auth.authenticate(aegis_session, x_aegis_csrf, require_csrf=True):
        raise HTTPException(403, "Valid session and CSRF token required")
    auth.revoke(aegis_session)
    response.delete_cookie("aegis_session", path="/", httponly=True,
                           secure=os.getenv("AEGIS_COOKIE_SECURE", "true").lower() != "false",
                           samesite="strict")
    return {"authenticated": False}


@app.get("/api/status")
def status(x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None)):
    require_admin(x_aegis_admin, aegis_session)
    return system_snapshot()


@app.get("/api/nodes")
def nodes(x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None)):
    require_admin(x_aegis_admin, aegis_session)
    return list_nodes()


@app.post("/api/nodes/enroll")
def node_enrollment(data: NodeEnroll, x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None), x_aegis_csrf: str | None = Header(default=None)):
    require_admin(x_aegis_admin, aegis_session, x_aegis_csrf, require_csrf=True)
    try:
        result = enroll_node(data.node_id, data.role)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return {"node_id": result["node_id"], "role": result["role"],
            "node_secret": result["secret"], "warning": "Store this secret securely; it is shown only once."}


@app.post("/api/nodes/{node_id}/revoke")
def node_revocation(node_id: str, x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None), x_aegis_csrf: str | None = Header(default=None)):
    require_admin(x_aegis_admin, aegis_session, x_aegis_csrf, require_csrf=True)
    if not revoke_node(node_id):
        raise HTTPException(404, "Node is not enrolled or is already revoked")
    return {"node_id": node_id, "status": "revoked"}


@app.post("/api/nodes/heartbeat")
async def node_heartbeat(request: Request, x_aegis_node_id: str = Header(),
                         x_aegis_node_timestamp: str = Header(),
                         x_aegis_node_nonce: str = Header(),
                         x_aegis_node_signature: str = Header()):
    body = await request.body()
    if len(body) > 16384:
        raise HTTPException(413, "Heartbeat body too large")
    if not verify_signed_heartbeat(x_aegis_node_id, x_aegis_node_timestamp,
                                   x_aegis_node_nonce, body, x_aegis_node_signature):
        raise HTTPException(401, "Node signature invalid, expired, revoked, or replayed")
    try:
        data = NodeBeat.model_validate_json(body)
    except Exception:
        raise HTTPException(400, "Invalid heartbeat body")
    if data.node_id != x_aegis_node_id:
        raise HTTPException(400, "Signed node ID does not match body")
    if not node_role_allowed(data.node_id, data.role):
        raise HTTPException(403, "Node role does not match its enrollment")
    try:
        return heartbeat(data.node_id, data.role, data.capabilities)
    except (ValueError, RuntimeError):
        raise HTTPException(400, "Heartbeat could not be registered")


@app.post("/api/traffic/observe")
async def observe(data: TrafficSample, x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None), x_aegis_csrf: str | None = Header(default=None)):
    require_admin(x_aegis_admin, aegis_session, x_aegis_csrf, require_csrf=True)
    result = detector.observe(data.count)
    decision = recommend("critical" if result["requests_in_window"] > detector.threshold * 3 else result["level"], data.source)
    alert = None
    incident_level = "critical" if result["requests_in_window"] > detector.threshold * 3 else result["level"]
    if incident_level != "normal":
        record_incident("application_traffic", incident_level, [f"requests_in_window={result['requests_in_window']}"])
        alert = await discord_alert("Application traffic anomaly", str(result))
    return {"detection": result, "mitigation": decision.__dict__, "discord": alert}


@app.post("/api/defense/sample")
async def defense_sample(x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None), x_aegis_csrf: str | None = Header(default=None)):
    require_admin(x_aegis_admin, aegis_session, x_aegis_csrf, require_csrf=True)
    result = host_defense.sample()
    alert = None
    if host_defense.should_alert(result):
        record_incident("host_network", result["level"], result.get("signals", []))
        alert = await discord_alert("Host network anomaly detected", str(result))
    return {"detection": result, "discord": alert,
            "mitigation": recommend(result["level"], "local-host").__dict__}


@app.get("/api/detection/live")
async def live_detection(x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None)):
    """Take one passive host-network sample for the authenticated live dashboard."""
    require_admin(x_aegis_admin, aegis_session)
    result = host_defense.sample()
    alert = None
    if host_defense.should_alert(result):
        record_incident("host_network", result["level"], result.get("signals", []))
        try:
            alert = await discord_alert("Live network anomaly detected", str({
                "level": result["level"],
                "signals": result.get("signals", []),
                "syn_recv": result.get("syn_recv"),
                "established": result.get("established"),
                "udp_sockets": result.get("udp_sockets"),
                "inbound_bits_per_second": result.get("inbound_bits_per_second"),
                "inbound_packets_per_second": result.get("inbound_packets_per_second"),
            }))
        except Exception:
            alert = {"sent": False, "reason": "notification_delivery_failed"}
    return {
        "detection": result,
        "discord": alert,
        "sampled_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "automatic_mitigation": False,
        "note": "Passive host telemetry only. Signals are heuristic and do not prove a DDoS attack.",
    }


@app.get("/api/incidents")
def incidents(limit: int = 100, x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None)):
    require_admin(x_aegis_admin, aegis_session)
    return list_incidents(limit)


@app.get("/api/upstream/status")
async def upstream(x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None)):
    require_admin(x_aegis_admin, aegis_session)
    result = upstream_status()
    if result["provider"] == "cloudflare":
        cloudflare = await cloudflare_protection_status()
        result["integration_mode"] = "cloudflare_read_only_dns_proxy_check"
        result["cloudflare"] = cloudflare
        result["integration_configured"] = cloudflare["configured"]
        result["state"] = cloudflare["state"]
        result["blockers"] = [] if cloudflare["configured"] and cloudflare.get("proxied_record_count", 0) else [cloudflare["note"]]
        result["note"] = cloudflare["note"]
    return result


@app.get("/api/cloudflare/zones")
async def zones(x_aegis_admin: str | None = Header(default=None), aegis_session: str | None = Cookie(default=None)):
    require_admin(x_aegis_admin, aegis_session)
    return await account_zones()
