import os
import httpx

async def account_zones():
    token = os.getenv('CLOUDFLARE_API_TOKEN', '').strip()
    if not token: return {'configured': False, 'zones': []}
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.get('https://api.cloudflare.com/client/v4/zones', headers={'Authorization': f'Bearer {token}'})
        response.raise_for_status()
        payload = response.json()
    return {'configured': True, 'zones': [{'id': z.get('id'), 'name': z.get('name'), 'status': z.get('status')} for z in payload.get('result', [])]}
