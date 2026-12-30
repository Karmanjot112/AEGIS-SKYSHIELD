import os
import httpx

async def discord_alert(title: str, detail: str):
    url = os.getenv('DISCORD_WEBHOOK_URL', '').strip()
    if not url: return {'sent': False, 'reason': 'webhook_not_configured'}
    async with httpx.AsyncClient(timeout=8) as client:
        response = await client.post(url, json={'content': f'**AEGIS SKYSHIELD™ | {title}**\n{detail}\n— MADE BY SKYKING™'})
        response.raise_for_status()
    return {'sent': True}
