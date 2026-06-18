import httpx
import os

async def verify_turnstile(token: str) -> bool:
    secret = os.getenv("TURNSTILE_SECRET_KEY")
    
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={"secret": secret, "response": token},
                timeout=10
            )
            result = response.json()
            return result.get("success", False)
    except Exception:
        return False
