# src/archive_scan.py
from __future__ import annotations
from typing import Optional
from pathlib import Path
import json, zipfile

from .scanner import load_engine, redact_text, redact_text_with_counts

# Optional JSON walker (use if src/jsonscan.py isn't present)
def _walk_json(obj, redact_fn):
    if isinstance(obj, dict):
        return {k: _walk_json(v, redact_fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_walk_json(v, redact_fn) for v in obj]
    if isinstance(obj, str):
        red, _ = redact_fn(obj)
        return red
    return obj

def scan_har_file(inp: str, out: str, dfa_dir: str, patterns: str, conf_yml: str, encoding: Optional[str] = None):
    engine, cfg = load_engine(dfa_dir, patterns, conf_yml)
    enc = encoding or cfg.get("input_encoding", "utf-8-sig")
    text = Path(inp).read_text(encoding=enc, errors=cfg.get("io_errors", "ignore"))
    try:
        data = json.loads(text)
    except Exception:
        # Fallback: treat as plain text
        red = redact_text(text, engine, cfg)
        Path(out).write_text(red, encoding="utf-8")
        return

    def rfn(s: str):
        return redact_text_with_counts(s, engine, cfg)

    red_data = _walk_json(data, rfn)
    Path(out).write_text(json.dumps(red_data, ensure_ascii=False), encoding="utf-8")

def scan_zip_file(inp_zip: str, out_zip: str, dfa_dir: str, patterns: str, conf_yml: str, encoding: Optional[str] = None):
    engine, cfg = load_engine(dfa_dir, patterns, conf_yml)
    enc = encoding or cfg.get("input_encoding", "utf-8-sig")
    io_err = cfg.get("io_errors", "ignore")

    with zipfile.ZipFile(inp_zip, "r") as zin, zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            if info.is_dir():
                zout.writestr(info, b"")
                continue
            with zin.open(info.filename, "r") as f:
                raw_bytes = f.read()
            ext = Path(info.filename).suffix.lower()
            try:
                if ext in {".json", ".har", ".log", ".txt"}:
                    text = raw_bytes.decode(enc, errors=io_err)
                    if ext == ".har" or ext == ".json":
                        try:
                            data = json.loads(text)
                            def rfn(s: str):
                                return redact_text_with_counts(s, engine, cfg)
                            red_data = _walk_json(data, rfn)
                            out_bytes = json.dumps(red_data, ensure_ascii=False).encode("utf-8")
                        except Exception:
                            red = redact_text(text, engine, cfg)
                            out_bytes = red.encode("utf-8")
                    else:
                        red = redact_text(text, engine, cfg)
                        out_bytes = red.encode("utf-8")
                else:
                    # Non-text content: passthrough
                    out_bytes = raw_bytes
            except Exception:
                out_bytes = raw_bytes
            zout.writestr(info, out_bytes)
