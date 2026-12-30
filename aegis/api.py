import json
import os
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field
from aegis.monitor import system_snapshot
from aegis.nodes import heartbeat, list_nodes, verify_signed_heartbeat
from aegis.traffic import Detector
from aegis.defense import HostDefense
from aegis.mitigation import recommend
from aegis.cloudflare import account_zones
from aegis.notifications import discord_alert

app = FastAPI(title="AEGIS SKYSHIELD™", version="0.4.0")
detector = Detector(int(os.getenv("AEGIS_RATE_THRESHOLD", "500")))
host_defense = HostDefense()

class NodeBeat(BaseModel):
    node_id: str = Field(min_length=1, max_length=128)
    role: str = "slave"
    capabilities: list[str] = []

class TrafficSample(BaseModel):
    count: int = Field(default=1, ge=1, le=100000)
    source: str = Field(default="aggregate", max_length=128)

def require_admin(x_aegis_admin: str | None):
    expected = os.getenv("AEGIS_ADMIN_API_TOKEN", "")
    if len(expected) < 32 or not x_aegis_admin or x_aegis_admin != expected:
        raise HTTPException(401, "Admin API token required")

@app.get("/health")
def health():
    return {"status": "ok", "product": "AEGIS SKYSHIELD™", "version": app.version}

@app.get("/api/status")
def status(x_aegis_admin: str | None = Header(default=None)):
    require_admin(x_aegis_admin)
    return system_snapshot()

@app.get("/api/nodes")
def nodes(x_aegis_admin: str | None = Header(default=None)):
    require_admin(x_aegis_admin)
    return list_nodes()

@app.post("/api/nodes/heartbeat")
async def node_heartbeat(request: Request, x_aegis_node_id: str = Header(),
                         x_aegis_node_timestamp: str = Header(),
                         x_aegis_node_nonce: str = Header(),
                         x_aegis_node_signature: str = Header()):
    body = await request.body()
    if not verify_signed_heartbeat(x_aegis_node_id, x_aegis_node_timestamp,
                                   x_aegis_node_nonce, body, x_aegis_node_signature):
        raise HTTPException(401, "Node signature invalid, expired, or replayed")
    try:
        data = NodeBeat.model_validate_json(body)
    except Exception:
        raise HTTPException(400, "Invalid heartbeat body")
    if data.node_id != x_aegis_node_id:
        raise HTTPException(400, "Signed node ID does not match body")
    return heartbeat(data.node_id, data.role, data.capabilities)

@app.post("/api/traffic/observe")
async def observe(data: TrafficSample, x_aegis_admin: str | None = Header(default=None)):
    require_admin(x_aegis_admin)
    result = detector.observe(data.count)
    decision = recommend("critical" if result["requests_in_window"] > detector.threshold * 3 else result["level"], data.source)
    alert = None
    if result["level"] != "normal":
        alert = await discord_alert("Application traffic anomaly", str(result))
    return {"detection": result, "mitigation": decision.__dict__, "discord": alert}

@app.post("/api/defense/sample")
async def defense_sample(x_aegis_admin: str | None = Header(default=None)):
    require_admin(x_aegis_admin)
    result = host_defense.sample()
    alert = None
    if host_defense.should_alert(result):
        alert = await discord_alert("Host network anomaly detected", str(result))
    return {"detection": result, "discord": alert, "mitigation": recommend(result["level"], "local-host").__dict__}

@app.get("/api/cloudflare/zones")
async def zones(x_aegis_admin: str | None = Header(default=None)):
    require_admin(x_aegis_admin)
    return await account_zones()
