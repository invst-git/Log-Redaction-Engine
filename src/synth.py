# src/synth.py
from __future__ import annotations
import random, string, time, itertools
from typing import Optional, Iterable, List, Dict

try:
    from confluent_kafka import Producer
except Exception:
    Producer = None  # only needed when sending to Kafka


# ---------------- Utilities ----------------
ALPHA = string.ascii_letters
AZ    = string.ascii_uppercase
DZ    = string.digits
B64URL = string.ascii_letters + string.digits + "-_"

DOMAINS = [
    "lapaki.com", "example.com", "contoso.com",
    "bank.co.in", "mailhost.net", "corp.local"
]
FIRST = ["alice","rahul","priya","mohan","sara","anil","meera","dinesh","naveen","rohan","sonali"]
LAST  = ["k","varma","iyer","nair","gupta","reddy","patel","khan","singh","das","rao"]

def _rand_choice(seq): return random.choice(seq)

def luhn_checksum(num: str) -> int:
    s = 0; flip = False
    for d in reversed(num):
        x = ord(d) - 48
        if flip:
            x *= 2
            if x > 9: x -= 9
        s += x; flip = not flip
    return s % 10

def make_card(valid: bool) -> str:
    # length 16 mostly; sprinkle others
    ln = random.choice([16]*8 + [15, 13, 19])
    digits = [str(random.randint(0,9)) for _ in range(ln)]
    if valid:
        # force checksum to 0 by fixing last digit
        digits[-1] = "0"
        c = luhn_checksum("".join(digits))
        digits[-1] = str((10 - c) % 10)
    else:
        # ensure NOT valid
        if luhn_checksum("".join(digits)) == 0:
            digits[-1] = str((int(digits[-1]) + 1) % 10)
    # add spaces/dashes occasionally
    s = "".join(digits)
    if random.random() < 0.6:
        sep = random.choice([" ", "-"])
        s = sep.join([s[i:i+4] for i in range(0, len(s), 4)])
    return s

def make_email() -> str:
    user = f"{_rand_choice(FIRST)}{random.randint(1,9999)}"
    if random.random() < 0.3: user += "." + _rand_choice(LAST)
    domain = _rand_choice(DOMAINS)
    return f"{user}@{domain}"

def make_pan() -> str:
    return "".join([
        "".join(_rand_choice(AZ) for _ in range(5)),
        "".join(_rand_choice(DZ) for _ in range(4)),
        _rand_choice(AZ),
    ])

def make_aadhaar() -> str:
    digits = "".join(_rand_choice(DZ) for _ in range(12))
    if random.random() < 0.5:
        sep = random.choice([" ", "-"])
        digits = sep.join([digits[i:i+4] for i in range(0, 12, 4)])
    return digits

def make_ifsc() -> str:
    return "".join([
        "".join(_rand_choice(AZ) for _ in range(4)),
        "0",
        "".join(_rand_choice(string.ascii_uppercase + DZ) for _ in range(6)),
    ])

def make_akid() -> str:
    # AWS AKID typically AKIA + 16 upper alnum
    return "AKIA" + "".join(_rand_choice(string.ascii_uppercase + DZ) for _ in range(16))

def make_jwt() -> str:
    def seg(n1=10, n2=24): return "".join(_rand_choice(B64URL) for _ in range(random.randint(n1, n2)))
    return f"ey{seg(6, 14)}.{seg(10, 20)}.{seg(12, 22)}"

NOISE = [
    "INFO startup complete",
    "DEBUG cache miss id={}",
    "WARN retry={} delay={}ms",
    "TRACE op={} latency={}µs",
    "INFO user={} status=OK"
]

def make_noise() -> str:
    t = _rand_choice(NOISE)
    return t.format(random.randint(1, 9999), random.randint(1, 500))

# -------------- Line templates --------------
def synth_line() -> str:
    choice = random.choices(
        population=["email","card_ok","card_bad","akid","pan","aadhaar","ifsc","jwt","noise"],
        weights   =[  3,      3,        2,        2,     2,      1,       1,     1,     3 ],
        k=1
    )[0]

    if choice == "email":
        return f"User email: {make_email()}"
    if choice == "card_ok":
        return f"Card: {make_card(valid=True)}"
    if choice == "card_bad":
        return f"Card: {make_card(valid=False)}"
    if choice == "akid":
        return f"Token: {make_akid()}"
    if choice == "pan":
        return f"PAN: {make_pan()}"
    if choice == "aadhaar":
        return f"AADHAAR: {make_aadhaar()}"
    if choice == "ifsc":
        return f"IFSC: {make_ifsc()}"
    if choice == "jwt":
        return f"JWT: {make_jwt()}"
    return make_noise()

# -------------- Output sinks --------------
class Sink:
    def write(self, line: str) -> None: ...
    def close(self) -> None: ...

class StdoutSink(Sink):
    def write(self, line: str) -> None:
        print(line)

class FileSink(Sink):
    def __init__(self, path: str): self.f = open(path, "a", encoding="utf-8", errors="ignore")
    def write(self, line: str) -> None: self.f.write(line + "\n"); self.f.flush()
    def close(self) -> None: self.f.close()

class KafkaSink(Sink):
    def __init__(self, bootstrap: str, topic: str):
        if Producer is None:
            raise RuntimeError("confluent-kafka not installed")
        self.topic = topic
        self.p = Producer({"bootstrap.servers": bootstrap, "linger.ms": 5, "acks": "all"})
    def write(self, line: str) -> None:
        # Redpanda/Kafka expects bytes; newline is fine
        self.p.produce(self.topic, value=(line+"\n").encode("utf-8"), on_delivery=self._cb)
        self.p.poll(0)
    def _cb(self, err, _msg):
        if err: print(f"[synth] delivery error: {err}")
    def close(self) -> None:
        self.p.flush(5)

# -------------- Main runner --------------
def run_synth(
    sink: Sink,
    rps: float = 30.0,
    jitter: float = 0.2,
    duration_sec: Optional[int] = None,
    seed: Optional[int] = None,
) -> None:
    """
    Continuously emit varied log lines at ~rps.
    jitter: 0..1 adds +/- jitter to cadence.
    duration_sec: None means run until Ctrl+C.
    """
    if seed is not None:
        random.seed(seed)
    start = time.time()
    i = 0
    try:
        while True:
            if duration_sec and (time.time() - start) >= duration_sec:
                break
            line = synth_line()
            sink.write(line)
            i += 1
            base = 1.0 / max(1e-6, rps)
            # jitter = +/- percentage of base
            j = base * jitter
            time.sleep(max(0, base + random.uniform(-j, j)))
    except KeyboardInterrupt:
        pass
    finally:
        sink.close()
