# src/compiler.py
import json, yaml
from pathlib import Path
from typing import Dict, List, Tuple, Set

from pyformlang.finite_automaton import EpsilonNFA, State, Symbol, Epsilon

# -------------------- Character classes (DFA-friendly) --------------------
AZ  = [chr(c) for c in range(ord('A'), ord('Z') + 1)]
az  = [chr(c) for c in range(ord('a'), ord('z') + 1)]
DZ  = [chr(c) for c in range(ord('0'), ord('9') + 1)]
ALPHA = AZ + az
ALNUM = ALPHA + DZ
EMAIL_LOCAL = ALNUM + ['.', '_', '%', '+', '-']
EMAIL_LABEL = ALNUM + ['-']
B64URL = ALNUM + ['-', '_']

def add_charset(enfa: EpsilonNFA, s: State, t: State, charset: List[str]):
    for ch in charset:
        enfa.add_transition(s, Symbol(ch), t)

def chain_literal(enfa: EpsilonNFA, start: State, lit: str) -> State:
    cur = start
    for ch in lit:
        nxt = State(f"{cur.value}|L|{ch}|{id(cur)}")
        add_charset(enfa, cur, nxt, [ch])
        cur = nxt
    return cur

def repeat_fixed(enfa: EpsilonNFA, start: State, charset: List[str], k: int) -> State:
    cur = start
    for i in range(k):
        nxt = State(f"{cur.value}|R{i}|{id(cur)}")
        add_charset(enfa, cur, nxt, charset)
        cur = nxt
    return cur

def one_or_more(enfa: EpsilonNFA, start: State, charset: List[str]) -> State:
    first = State(f"{start.value}|PLUS0|{id(start)}")
    add_charset(enfa, start, first, charset)
    add_charset(enfa, first, first, charset)  # self-loop for 1+
    return first

def at_least_k_letters(enfa: EpsilonNFA, start: State, k: int) -> State:
    cur = repeat_fixed(enfa, start, ALPHA, k)
    add_charset(enfa, cur, cur, ALPHA)
    return cur

# -------------------- Pattern builders: return (start, [finals]) --------------------
def build_pan(enfa: EpsilonNFA) -> Tuple[State, List[State]]:
    s = State("PAN_S")
    cur = repeat_fixed(enfa, s, AZ, 5)
    cur = repeat_fixed(enfa, cur, DZ, 4)
    f = State("PAN_F")
    add_charset(enfa, cur, f, AZ)
    enfa.add_final_state(f)
    return s, [f]

def build_aadhaar(enfa: EpsilonNFA) -> Tuple[State, List[State]]:
    SEP = [' ', '-']
    s = State("AADHAAR_S")
    prev = s
    for i in range(1, 13):
        dstate = State(f"AAD_D{i}")
        add_charset(enfa, prev, dstate, DZ)
        if i > 1:
            sep = State(f"AAD_SEP_{i-1}")
            add_charset(enfa, prev, sep, SEP)
            add_charset(enfa, sep, dstate, DZ)
        prev = dstate
    enfa.add_final_state(prev)
    return s, [prev]

def build_ifsc(enfa: EpsilonNFA) -> Tuple[State, List[State]]:
    s = State("IFSC_S")
    cur = repeat_fixed(enfa, s, AZ, 4)
    cur = chain_literal(enfa, cur, "0")
    f = repeat_fixed(enfa, cur, AZ + DZ, 6)
    enfa.add_final_state(f)
    return s, [f]

def build_email_simple(enfa: EpsilonNFA) -> Tuple[State, List[State]]:
    s = State("EMAIL_S")
    cur = one_or_more(enfa, s, EMAIL_LOCAL)
    cur = chain_literal(enfa, cur, "@")
    label1 = one_or_more(enfa, cur, EMAIL_LABEL)
    dot = State("EMAIL_DOT")
    add_charset(enfa, label1, dot, ['.'])
    lab_loop = one_or_more(enfa, dot, EMAIL_LABEL)
    add_charset(enfa, lab_loop, dot, ['.'])
    f = at_least_k_letters(enfa, dot, 2)
    enfa.add_final_state(f)
    return s, [f]

def build_card_13_19(enfa: EpsilonNFA) -> Tuple[State, List[State]]:
    SEP = [' ', '-']
    s = State("CARD_S")
    prev = s
    finals: List[State] = []
    for i in range(1, 20):
        dstate = State(f"CARD_D{i}")
        add_charset(enfa, prev, dstate, DZ)
        if i > 1:
            sep = State(f"CARD_SEP_{i-1}")
            add_charset(enfa, prev, sep, SEP)
            add_charset(enfa, sep, dstate, DZ)
        prev = dstate
        if 13 <= i <= 19:
            enfa.add_final_state(dstate)
            finals.append(dstate)
    return s, finals

def build_aws_akid(enfa: EpsilonNFA) -> Tuple[State, List[State]]:
    s = State("AKID_S")
    cur = chain_literal(enfa, s, "AKIA")
    f = repeat_fixed(enfa, cur, AZ + DZ, 16)
    enfa.add_final_state(f)
    return s, [f]

def build_jwt_3seg(enfa: EpsilonNFA) -> Tuple[State, List[State]]:
    s = State("JWT_S")
    cur = one_or_more(enfa, s, B64URL)
    cur = chain_literal(enfa, cur, ".")
    cur = one_or_more(enfa, cur, B64URL)
    cur = chain_literal(enfa, cur, ".")
    f = one_or_more(enfa, cur, B64URL)
    enfa.add_final_state(f)
    return s, [f]

BUILDERS = {
    "PAN": build_pan,
    "AADHAAR": build_aadhaar,
    "IFSC": build_ifsc,
    "EMAIL": build_email_simple,
    "CARD": build_card_13_19,
    "AWS_AKID": build_aws_akid,
    "JWT": build_jwt_3seg,
}

def compile_superdfa(cfg, out_dir: str) -> None:
    patterns = cfg.get("patterns", [])
    priorities: Dict[str, int] = cfg.get("priorities", {})

    enfa = EpsilonNFA()
    gstart = State("GSTART")
    enfa.add_start_state(gstart)

    # FINAL NAME -> set(pattern_ids)
    final_name_to_pids: Dict[str, Set[str]] = {}

    for p in patterns:
        pid = p["id"]
        builder = BUILDERS.get(pid)
        if not builder:
            continue
        s, finals = builder(enfa)
        enfa.add_transition(gstart, Epsilon(), s)  # ε from global start
        for f in finals:
            enfa.add_final_state(f)  # idempotent
            fname = getattr(f, "value", str(f))
            final_name_to_pids.setdefault(fname, set()).add(pid)

    # Determinize + minimize
    dfa = enfa.to_deterministic().minimize()

    # Stable ordering for JSON
    states = sorted(list(dfa.states), key=lambda x: str(getattr(x, "value", x)))
    state_index = {str(getattr(s, "value", s)): i for i, s in enumerate(states)}
    start_state = state_index[str(getattr(next(iter(dfa.start_states)), "value"))]

    # Transitions (defensive: normalize container returns)
    transitions: Dict[int, Dict[str, int]] = {}
    for s in states:
        si = state_index[str(getattr(s, "value", s))]
        for sym in dfa.symbols:
            t = dfa._transition_function(s, sym)
            if t is None:
                continue
            if isinstance(t, (set, frozenset, list, tuple)):
                if not t:
                    continue
                if len(t) != 1:
                    raise RuntimeError("Non-singleton transition in DFA (unexpected).")
                t = next(iter(t))
            tv = str(getattr(t, "value", t))
            sv = str(getattr(sym, "value", sym))
            transitions.setdefault(si, {})[sv] = state_index[tv]

    # Finals: annotate accepting DFA states with pattern IDs (by marker presence)
    finals: Dict[int, List[Dict[str, int]]] = {}
    for fs in dfa.final_states:
        fname = str(getattr(fs, "value", fs))
        pids: Set[str] = set()
        for marker_name, pidset in final_name_to_pids.items():
            if marker_name in fname:
                pids.update(pidset)
        if pids:
            idx = state_index[str(getattr(fs, "value", fs))]
            finals[idx] = sorted(
                [{"id": pid, "priority": int(priorities.get(pid, 0))} for pid in pids],
                key=lambda x: x["priority"], reverse=True
            )

    payload = {
        "version": "superdfa-v1",
        "start": start_state,
        "transitions": transitions,
        "finals": finals,
    }
    Path(out_dir, "superdfa.json").write_text(
        json.dumps(payload, ensure_ascii=False),
        encoding="utf-8"
    )

def compile_patterns(patterns_yml: str, out_dir: str):
    cfg = yaml.safe_load(Path(patterns_yml).read_text(encoding="utf-8"))
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    Path(out_dir, "patterns_cache.json").write_text(
        json.dumps(
            {"priorities": cfg.get("priorities", {}), "patterns": cfg.get("patterns", [])},
            indent=2
        ),
        encoding="utf-8"
    )
    compile_superdfa(cfg, out_dir)
