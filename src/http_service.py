# src/http_service.py
from __future__ import annotations
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, Request, Response, HTTPException
from pydantic import BaseModel

from .scanner import load_engine, redact_text

# ---- App init & shared engine ------------------------------------------------
app = FastAPI(title="LogShield Redaction API", version="1.0")

# Lazy globals populated in init_app()
ENGINE = None
CFG: Dict[str, Any] = {}
POLICY_VERSION = "unknown"


def init_app(dfa_dir: str, patterns: str, conf_yml: str, input_encoding: Optional[str] = None):
    global ENGINE, CFG, POLICY_VERSION
    ENGINE, CFG = load_engine(dfa_dir, patterns, conf_yml)
    if input_encoding:
        CFG["input_encoding"] = input_encoding
    POLICY_VERSION = str(CFG.get("policy_version", "unknown"))


# ---- Request models -----------------------------------------------------------
class RedactTextIn(BaseModel):
    text: str


class RedactLinesIn(BaseModel):
    lines: List[str]


class RecordBatchIn(BaseModel):
    # e.g., {"records": [{"message":"..."}, {"message":"..."}], "field":"message"}
    records: List[Dict[str, Any]]
    field: Optional[str] = "message"


# ---- Helpers -----------------------------------------------------------------
def _decode_text(b: bytes) -> str:
    enc = CFG.get("input_encoding", "utf-8")
    err = CFG.get("io_errors", "ignore")
    s = b.decode(enc, errors=err)
    if CFG.get("strip_bom", True):
        s = s.replace("\ufeff", "")
    if CFG.get("normalize_newlines", True):
        s = s.replace("\r\n", "\n").replace("\r", "\n")
    return s


# ---- Endpoints ---------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "ok": True,
        "policy_version": POLICY_VERSION,
        "unicode_normalization": CFG.get("unicode_normalization"),
        "chunk_size_bytes": CFG.get("chunk_size_bytes"),
    }


@app.post("/redact/text", response_class=Response)
async def redact_text_plain(req: Request):
    """
    Accepts either:
      - text/plain body
      - application/json: {"text":"..."}
    Returns text/plain (UTF-8, LF newlines).
    """
    ctype = req.headers.get("content-type", "")
    if "application/json" in ctype:
        data = await req.json()
        if not isinstance(data, dict) or "text" not in data:
            raise HTTPException(status_code=400, detail="Expected JSON object with 'text'")
        red = redact_text(str(data["text"]), ENGINE, CFG)
        return Response(content=red, media_type="text/plain; charset=utf-8")

    # default: treat as raw text
    raw = await req.body()
    txt = _decode_text(raw)
    red = redact_text(txt, ENGINE, CFG)
    return Response(content=red, media_type="text/plain; charset=utf-8")


@app.post("/redact/lines")
async def redact_lines(payload: RedactLinesIn):
    """JSON: {"lines":["...","..."]} -> {"lines":["redacted","redacted"]}"""
    out = [redact_text(line, ENGINE, CFG) for line in payload.lines]
    return {"lines": out}


@app.post("/redact/records")
async def redact_records(payload: RecordBatchIn):
    """
    JSON:
      {"records":[{"message":"..."}, ...], "field":"message"}
    Returns:
      {"records":[{"message":"[REDACTED]..."}, ...]}
    If field missing in a record, it's left as-is.
    """
    field = payload.field or "message"
    out = []
    for rec in payload.records:
        if field in rec and isinstance(rec[field], str):
            rec = dict(rec)  # copy
            rec[field] = redact_text(rec[field], ENGINE, CFG)
        out.append(rec)
    return {"records": out}


    
