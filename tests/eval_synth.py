# tests/eval_synth.py
import random, json, sys
from pathlib import Path

# Ensure the project root (with 'src') is importable when run directly
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.scanner import load_engine, redact_text_with_counts

BENIGN = "Order {n} shipped on 2025-08-20; Ref {ref}\n"
EMAILS = ["alice@example.com", "bob@work.org", "test.user@domain.co"]
CARDS = ["4111 1111 1111 1111", "5555555555554444"]
PANS  = ["ABCDE1234F", "AAAAA0000Z"]

def synth(n=5000):
    lines, truth = [], {"EMAIL": 0, "CARD": 0, "PAN": 0}
    for i in range(n):
        r = random.random()
        if r < 0.33:
            e = random.choice(EMAILS); lines.append(f"User {e}\n"); truth["EMAIL"] += 1
        elif r < 0.66:
            c = random.choice(CARDS); lines.append(f"Card {c}\n"); truth["CARD"] += 1
        else:
            p = random.choice(PANS); lines.append(f"PAN {p}\n"); truth["PAN"] += 1
        if random.random() < 0.25:
            lines.append(BENIGN.format(n=i, ref=100000 + i))
    return "".join(lines), truth

def main():
    (ROOT / "metrics").mkdir(exist_ok=True)
    engine, cfg = load_engine("dfa_cache", "patterns.yml", "redactor_config.yml")
    text, truth = synth()
    red, counts = redact_text_with_counts(text, engine, cfg)
    (ROOT / "metrics" / "synth_input.log").write_text(text, encoding="utf-8")
    (ROOT / "metrics" / "synth_redacted.log").write_text(red, encoding="utf-8")
    recall = {k: (counts.get(k, 0) / truth[k]) if truth[k] else 1.0 for k in truth}
    report = {"planted": truth, "found": counts, "recall": recall}
    (ROOT / "metrics" / "synth_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
