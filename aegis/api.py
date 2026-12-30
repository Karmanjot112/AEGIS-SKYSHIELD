import os
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from aegis.monitor import system_snapshot
from aegis.nodes import heartbeat, list_nodes
from aegis.traffic import Detector
from aegis.mitigation import recommend
from aegis.security import verify_password, verify_totp
from aegis.cloudflare import account_zones
from aegis.notifications import discord_alert

app = FastAPI(title='AEGIS SKYSHIELD™', version='0.2.0')
detector = Detector(int(os.getenv('AEGIS_RATE_THRESHOLD', '500')))
class Login(BaseModel): username: str; password: str; otp: str
class NodeBeat(BaseModel): node_id: str; role: str = 'slave'; capabilities: list[str] = []
class TrafficSample(BaseModel): count: int = 1; source: str = 'aggregate'

def require_admin(x_aegis_admin: str | None):
    expected = os.getenv('AEGIS_ADMIN_API_TOKEN', '')
    if not expected or not x_aegis_admin or x_aegis_admin != expected: raise HTTPException(401, 'Admin API token required')

@app.get('/health')
def health(): return {'status': 'ok', 'product': 'AEGIS SKYSHIELD™'}
@app.get('/api/status')
def status(x_aegis_admin: str | None = Header(default=None)): require_admin(x_aegis_admin); return system_snapshot()
@app.get('/api/nodes')
def nodes(x_aegis_admin: str | None = Header(default=None)): require_admin(x_aegis_admin); return list_nodes()
@app.post('/api/nodes/heartbeat')
def node_heartbeat(data: NodeBeat, x_aegis_node_token: str | None = Header(default=None)):
    expected = os.getenv('AEGIS_NODE_SHARED_TOKEN', '')
    if not expected or x_aegis_node_token != expected: raise HTTPException(401, 'Node credential rejected')
    return heartbeat(data.node_id, data.role, data.capabilities)
@app.post('/api/traffic/observe')
async def observe(data: TrafficSample, x_aegis_admin: str | None = Header(default=None)):
    require_admin(x_aegis_admin)
    result = detector.observe(data.count)
    decision = recommend('critical' if result['requests_in_window'] > detector.threshold * 3 else result['level'], data.source)
    if result['level'] != 'normal': await discord_alert('Traffic anomaly', str(result))
    return {'detection': result, 'mitigation': decision.__dict__}
@app.get('/api/cloudflare/zones')
async def zones(x_aegis_admin: str | None = Header(default=None)): require_admin(x_aegis_admin); return await account_zones()
