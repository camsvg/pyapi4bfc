import hmac
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel

userhashdb: list[str] = []
whitelistkey: str = ""
DATA_FILE = os.getenv("DATA_FILE", "users.txt")

def datainit(filepath: str):
    global userhashdb, whitelistkey
    if not os.path.exists(filepath):
        print(f"Warning: {filepath} not found.")
        return

    with open(filepath, "r", encoding="utf-8") as file:
        # First line is the whitelist key
        whitelistkey = file.readline().strip()
        # Remaining lines are the user hashes
        userhashdb = [line.strip() for line in file if line.strip()]

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Runs automatically when Render boots up your server
    datainit(DATA_FILE)
    yield

app = FastAPI(lifespan=lifespan)

class AuthRequest(BaseModel):
    whitelistkey: str
    userhash: str

def passcmp(password: str) -> bytes:
    for stored_hash in userhashdb:
        if hmac.compare_digest(stored_hash, password):
            return b"1"
    return b"0"

# Converted to POST because sending passwords/hashes in a request body is standard & safer
@app.post("/verify")
def verify_user(data: AuthRequest):
    if not whitelistkey or not hmac.compare_digest(data.whitelistkey, whitelistkey):
        raise HTTPException(status_code=403, detail="You are not whitelisted")
    
    result = passcmp(data.userhash)
    return Response(content=result, media_type="text/plain")

@app.get("/")
def health_check():
    return {"status": "online", "loaded_hashes": len(userhashdb)}
