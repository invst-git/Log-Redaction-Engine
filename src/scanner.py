# src/scanner.py
# Hybrid scanner with streaming + SuperDFA + regex disambiguation + policy controls.

import json
import yaml
import regex
import unicodedata
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Tuple, Optional, Union, IO

from .validators import luhn_ok, verhoeff_ok
from .policy import mask_card, mask_email, mask_email_policy


# -------------------- Common helpers --------------------
def _normalize(s: str, form: str) -> str:
    return unicodedata.normalize(form, s or "NFKC")


def _apply_mask(mask_tpl: str, raw: str) -> str:
    if mask_tpl.startswith("CARD:"):
        return mask_card(raw)
    if mask_tpl.startswith("[EMAIL]"):
        return mask_email(raw)
    return mask_tpl


def _validator_ok(kind: Optional[str], text: str) -> bool:
    if not kind:
        return True
    if kind == "luhn":
        digits = "".join(c for c in text if c.isdigit())
        return luhn_ok(digits)
    if kind == "verhoeff":
        digits = "".join(c for c in text if c.isdigit())
        return verhoeff_ok(digits)
    return True


# ==================== Super DFA mode ====================
class SuperDFA:
    def __init__(
        self,
        meta: dict,
        patt_meta: dict,
        allow_domains: Optional[set] = None,
        deny_res: Optional[List[regex.Pattern]] = None,
    ):
        self.start: int = int(meta["start"])
        self.trans: Dict[int, Dict[str, int]] = {
            int(s): {k: int(v) for k, v in d.items()}
            for s, d in meta.get("transitions", {}).items()
        }
        self.finals: Dict[int, List[Dict]] = {
            int(s): sorted(arr, key=lambda x: int(x["priority"]), reverse=True)
            for s, arr in meta.get("finals", {}).items()
        }
        # patt_meta: id -> {..., "re_full", "validator_policy", "card_mask_policy", "pan_case_sensitive", "keep_email_domain", "mask"}
        self.patt_meta = patt_meta
        self.allow_domains = set(allow_domains or [])
        self.deny_res = list(deny_res or [])

    # Non-stream convenience
    def scan_leftmost_longest(self, text: str) -> str:
        out, _, _ = self._scan_buffer(text, len(text), counts=False)
        return out

    def scan_leftmost_longest_counts(self, text: str) -> Tuple[str, Dict[str, int]]:
        out, cdict, _ = self._scan_buffer(text, len(text), counts=True)
        return out, (cdict or {})

    # Core streaming scanner over a buffer; safe_limit enables chunk-boundary handling
    def _scan_buffer(self, buf: str, safe_limit: int, counts: bool = False):
        n = len(buf)
        i = 0
        out: List[str] = []
        cdict = defaultdict(int) if counts else None

        while i < min(safe_limit, n):
            state = self.start
            last_accept: Optional[Tuple[int, Dict]] = None  # (end_idx, pat_ent)
            j = i
            while j < n:
                ch = buf[j]
                ns = self.trans.get(state, {}).get(ch)
                if ns is None:
                    break
                state = ns
                if state in self.finals:
                    cand = self._pick_best(self.finals[state], buf[i:j + 1])
                    if cand is not None:
                        last_accept = (j, cand)
                j += 1
                if j >= safe_limit and safe_limit < n:
                    # stop before unsafe boundary
                    return "".join(out), (dict(cdict) if counts else None), i

            if last_accept:
                end, pat = last_accept
                raw = buf[i:end + 1]
                pid = pat["id"]
                meta = self.patt_meta.get(pid, {})

                # EMAIL masking needs policy-aware behavior (keep domain iff allowed)
                if pid == "EMAIL":
                    out.append(
                        mask_email_policy(
                            raw,
                            keep_domain=bool(meta.get("keep_email_domain", True)),
                            allow_domains=self.allow_domains,
                        )
                    )
                else:
                    out.append(_apply_mask(meta.get("mask", ""), raw))

                if counts:
                    cdict[pid] += 1
                i = end + 1
            else:
                out.append(buf[i])
                i += 1

        return "".join(out), (dict(cdict) if counts else None), i

    def _pick_best(self, finals_list: List[Dict], raw: str) -> Optional[Dict]:
        """Resolve multiple pattern IDs at an accepting DFA state:
           1) Deny patterns (global) block.
           2) Anchored original regex must fullmatch.
           3) PAN uppercase policy.
           4) Validators (global validator_policy + card override).
           5) Priority order (already sorted).
        """
        # 1) Deny patterns
        for dr in self.deny_res:
            if dr.search(raw):
                return None

        filtered: List[Dict] = []
        for ent in finals_list:
            meta = self.patt_meta.get(ent["id"])
            if not meta:
                continue

            # 2) Anchored regex full match (if available)
            re_full = meta.get("re_full")
            if re_full is not None and not re_full.fullmatch(raw):
                continue

            # 3) PAN uppercase enforcement
            if ent["id"] == "PAN" and meta.get("pan_case_sensitive", True):
                letters = [c for c in raw if c.isalpha()]
                if any(not c.isupper() for c in letters):
                    continue

            # 4) Validators with global + per-type policy
            ok = _validator_ok(meta.get("validator"), raw)
            if not ok:
                # Card-specific override
                if ent["id"] == "CARD" and meta.get("card_mask_policy", "mask_on_fail") == "mask_on_fail":
                    ok = True
                # Global validator policy for all others
                elif meta.get("validator_policy", "mask_on_fail") == "mask_on_fail":
                    ok = True
            if not ok:
                continue

            filtered.append(ent)

        if not filtered:
            return None
        # 5) Priority already descending
        return filtered[0]


# ==================== Regex-compat mode ====================
def _load_regex_engine(cache_dir: str, conf_yml: str, patterns_yml: str):
    cache = json.loads(Path(cache_dir, "patterns_cache.json").read_text(encoding="utf-8"))
    priorities = cache.get("priorities", {})
    raw_patterns = cache.get("patterns", [])
    compiled = []
    flags = regex.VERSION1 | regex.UNICODE
    for p in raw_patterns:
        rid = p["id"]
        rx = p["regex"]
        cre = regex.compile(rx, flags=flags)
        compiled.append({
            "id": rid,
            "priority": int(priorities.get(rid, 0)),
            "re": cre,
            "mask": p["mask"],
            "validator": p.get("validator")
        })
    compiled.sort(key=lambda x: x["priority"], reverse=True)
    conf = yaml.safe_load(Path(conf_yml).read_text(encoding="utf-8")) or {}
    return compiled, conf


def _regex_scan_buffer(engine, buf: str, safe_limit: int, counts: bool = False, conf: Optional[dict] = None):
    n = len(buf)
    i = 0
    out: List[str] = []
    cdict = defaultdict(int) if counts else None

    card_policy = (conf or {}).get("card_mask_policy", "mask_on_fail")
    validator_policy = (conf or {}).get("validator_policy", "mask_on_fail")
    keep_email_domain = bool((conf or {}).get("keep_email_domain", True))
    allow_domains = set(((conf or {}).get("allow_domains") or []))
    deny_res = [regex.compile(p, flags=regex.VERSION1 | regex.UNICODE) for p in (conf or {}).get("deny_patterns", [])]

    while i < min(safe_limit, n):
        best = None  # (end, idx, match)
        for idx, p in enumerate(engine):
            m = p["re"].match(buf, i)
            if not m:
                continue
            end = m.end()
            if (best is None) or (end > best[0]) or (end == best[0] and idx < best[1]):
                best = (end, idx, m)
        if best:
            end, idx, m = best
            raw = buf[i:end]

            # deny patterns
            valid = True
            for dr in deny_res:
                if dr.search(raw):
                    valid = False
                    break

            # validators and override
            if valid:
                valid = _validator_ok(engine[idx].get("validator"), raw)
                if not valid and engine[idx]["id"] == "CARD" and card_policy == "mask_on_fail":
                    valid = True
                elif not valid and validator_policy == "mask_on_fail":
                    valid = True

            if valid:
                pid = engine[idx]["id"]
                if pid == "EMAIL":
                    masked = mask_email_policy(raw, keep_domain=keep_email_domain, allow_domains=allow_domains)
                else:
                    masked = _apply_mask(engine[idx]["mask"], raw)

                out.append(masked)
                if counts:
                    cdict[pid] += 1
                i = end
                continue

        if i + 1 > safe_limit and safe_limit < n:
            return "".join(out), (dict(cdict) if counts else None), i
        out.append(buf[i])
        i += 1

    return "".join(out), (dict(cdict) if counts else None), i


# ==================== Public API (auto-switch) ====================
def _try_load_superdfa(dfa_dir: str, patterns_yml: str, conf_yml: str) -> Optional[Tuple["SuperDFA", dict]]:
    path = Path(dfa_dir, "superdfa.json")
    if not path.exists():
        return None
    meta = json.loads(path.read_text(encoding="utf-8"))
    patt_cfg = yaml.safe_load(Path(patterns_yml).read_text(encoding="utf-8")) or {}
    conf = yaml.safe_load(Path(conf_yml).read_text(encoding="utf-8")) or {}
    priorities = patt_cfg.get("priorities", {})
    pan_cs = bool(conf.get("pan_case_sensitive", True))
    card_policy = conf.get("card_mask_policy", "mask_on_fail")
    validator_policy = conf.get("validator_policy", "mask_on_fail")
    keep_email_domain = bool(conf.get("keep_email_domain", True))
    allow_domains = set((conf.get("allow_domains") or []))
    deny_res = [regex.compile(p, flags=regex.VERSION1 | regex.UNICODE) for p in (conf.get("deny_patterns") or [])]

    # compile anchored originals for disambiguation only
    patt_meta = {}
    flags = regex.VERSION1 | regex.UNICODE
    for p in patt_cfg.get("patterns", []):
        pid = p["id"]
        rx = p.get("regex", None)
        re_full = regex.compile(rf"^(?:{rx})$", flags=flags) if rx else None
        patt_meta[pid] = {
            "mask": p["mask"],
            "validator": p.get("validator"),
            "priority": int(priorities.get(pid, 0)),
            "pan_case_sensitive": pan_cs,
            "card_mask_policy": card_policy,
            "validator_policy": validator_policy,
            "keep_email_domain": keep_email_domain,
            "re_full": re_full,
        }
    engine = SuperDFA(meta, patt_meta, allow_domains=allow_domains, deny_res=deny_res)
    return engine, conf


def load_engine(cache_dir: str, patterns_yml: str, conf_yml: str):
    superdfa = _try_load_superdfa(cache_dir, patterns_yml, conf_yml)
    if superdfa:
        engine, conf = superdfa
        return engine, conf
    return _load_regex_engine(cache_dir, conf_yml, patterns_yml)


def redact_text(text: str, engine, conf) -> str:
    text = _normalize(text, conf.get("unicode_normalization", "NFKC"))
    if isinstance(engine, SuperDFA):
        return engine.scan_leftmost_longest(text)
    out, _, _ = _regex_scan_buffer(engine, text, len(text), counts=False, conf=conf)
    return out


def redact_text_with_counts(text: str, engine, conf):
    text = _normalize(text, conf.get("unicode_normalization", "NFKC"))
    if isinstance(engine, SuperDFA):
        return engine.scan_leftmost_longest_counts(text)
    out, cdict, _ = _regex_scan_buffer(engine, text, len(text), counts=True, conf=conf)
    return out, (cdict or {})


# ==================== Streaming API ====================
def _open_out(out_path: str) -> Tuple[IO[str], bool]:
    import sys
    if out_path == "-" or out_path == "":
        return sys.stdout, True
    return open(out_path, "w", encoding="utf-8", errors="ignore"), False


def stream_redact_to_file(
    in_path: str,
    out_path: str,
    engine_or_patterns: Union[SuperDFA, list],
    conf: dict,
    with_counts: bool = False,
    encoding: Optional[str] = None,
    errors: Optional[str] = None,
) -> Dict[str, Union[int, float, dict]]:
    enc = encoding or conf.get("input_encoding", "utf-8-sig")
    err = errors or conf.get("io_errors", "ignore")
    chunk = int(conf.get("chunk_size_bytes", 65536))
    overlap = int(conf.get("overlap_bytes", 96))

    total_bytes = 0
    counts = defaultdict(int) if with_counts else None

    fout, is_stdout = _open_out(out_path)
    try:
        with open(in_path, "r", encoding=enc, errors=err) as fin:
            carry = ""
            while True:
                part = fin.read(chunk)
                if part == "":
                    if carry:
                        buf = carry
                        safe = len(buf)
                        norm = _normalize(buf, conf.get("unicode_normalization", "NFKC"))
                        if isinstance(engine_or_patterns, SuperDFA):
                            out, cdict, i_next = engine_or_patterns._scan_buffer(norm, safe, counts=with_counts)
                        else:
                            out, cdict, i_next = _regex_scan_buffer(engine_or_patterns, norm, safe, counts=with_counts, conf=conf)
                        fout.write(out + norm[i_next:])
                        if with_counts and cdict:
                            for k, v in cdict.items():
                                counts[k] += v
                    break

                total_bytes += len(part.encode(enc, errors=err))
                buf = carry + part
                buf_norm = _normalize(buf, conf.get("unicode_normalization", "NFKC"))
                safe = max(0, len(buf_norm) - overlap)

                if isinstance(engine_or_patterns, SuperDFA):
                    out, cdict, i_next = engine_or_patterns._scan_buffer(buf_norm, safe, counts=with_counts)
                else:
                    out, cdict, i_next = _regex_scan_buffer(engine_or_patterns, buf_norm, safe, counts=with_counts, conf=conf)

                fout.write(out)
                if with_counts and cdict:
                    for k, v in cdict.items():
                        counts[k] += v

                carry = buf[i_next:]
    finally:
        if not is_stdout:
            fout.close()

    return {
        "bytes_in": total_bytes,
        "counts": (dict(counts) if counts else {}),
    }
