# src/jsonscan.py
import json
from .scanner import redact_text

def _walk(v, engine, cfg):
    if isinstance(v, str):
        return redact_text(v, engine, cfg)
    if isinstance(v, list):
        return [_walk(x, engine, cfg) for x in v]
    if isinstance(v, dict):
        return {k: _walk(val, engine, cfg) for k, val in v.items()}
    return v

def redact_json_text(s, engine, cfg):
    # Remove UTF-8 BOM if present (common with PowerShell Out-File -Encoding utf8)
    if s.startswith("\ufeff"):
        s = s.lstrip("\ufeff")
    obj = json.loads(s)
    obj2 = _walk(obj, engine, cfg)
    return json.dumps(obj2, ensure_ascii=False)
