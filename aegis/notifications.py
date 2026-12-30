"""Discord webhook notifications with safe mention handling."""
import os
import httpx

async def discord_alert(title: str, detail: str):
    url = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
    if not url:
        return {"sent": False, "reason": "webhook_not_configured"}
    # Never allow untrusted event details to trigger @everyone or role/user mentions.
    message = f"**AEGIS SKYSHIELD™ | {title[:180]}**\n{detail[:1700]}\n— MADE BY SKYKING™"
    async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
        response = await client.post(
            url,
            json={"content": message, "allowed_mentions": {"parse": []}},
        )
        response.raise_for_status()
    return {"sent": True, "status_code": response.status_code}
