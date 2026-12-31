from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import os
import hmac
import hashlib
import json
import time
from urllib.parse import parse_qsl

app = FastAPI(title="MAGA DONAT API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://amuzafarovxaker-hue.github.io"
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

BOT_TOKEN = os.getenv("BOT_TOKEN")


@app.get("/")
def home():
    return {
        "name": "MAGA DONAT API",
        "status": "running"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


def verify_telegram_data(init_data: str):
    if not BOT_TOKEN:
        raise HTTPException(500, "BOT_TOKEN is not configured")

    try:
        params = dict(parse_qsl(init_data))
        received_hash = params.pop("hash")

        data_check = "\n".join(
            f"{key}={value}"
            for key, value in sorted(params.items())
        )

        secret = hmac.new(
            b"WebAppData",
            BOT_TOKEN.encode(),
            hashlib.sha256
        ).digest()

        calculated_hash = hmac.new(
            secret,
            data_check.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            calculated_hash, received_hash
        ):
            raise HTTPException(403, "Invalid Telegram data")

        auth_date = int(params["auth_date"])

        if time.time() - auth_date > 86400:
            raise HTTPException(403, "Telegram data expired")

        return json.loads(params["user"])

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "Invalid init data")


@app.post("/api/auth")
def telegram_auth(data: dict):
    init_data = data.get("initData", "")

    if not init_data:
        raise HTTPException(400, "Missing Telegram data")

    user = verify_telegram_data(init_data)

    return {
        "success": True,
        "user": user
    }
