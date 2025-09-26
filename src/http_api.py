# src/http_api.py
from __future__ import annotations
from fastapi import FastAPI, UploadFile, File, Form
from pydantic import BaseModel
from typing import Optional, Tuple
from .scanner import load_engine, redact_text_with_counts

def make_app(dfa_dir: str, patterns: str, conf_yml: str) -> FastAPI:
    engine, cfg = load_engine(dfa_dir, patterns, conf_yml)
    app = FastAPI(title="LogShield Redaction API", version="1.0")

    class RedactReq(BaseModel):
        text: str

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/redact")
    def redact(req: RedactReq):
        red, counts = redact_text_with_counts(req.text, engine, cfg)
        return {"redacted": red, "counts": counts, "policy_version": cfg.get("policy_version", "NA")}

    @app.post("/redact-file")
    async def redact_file(file: UploadFile = File(...), encoding: Optional[str] = Form(None)):
        enc = encoding or cfg.get("input_encoding", "utf-8-sig")
        data = (await file.read()).decode(enc, errors=cfg.get("io_errors", "ignore"))
        red, counts = redact_text_with_counts(data, engine, cfg)
        return {"filename": file.filename, "redacted": red, "counts": counts}

    return app

if __name__ == "__main__":
    app = make_app("dfa_cache", "patterns.yml", "redactor_config.yml")
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)