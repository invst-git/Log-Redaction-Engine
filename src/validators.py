# src/validators.py
from collections import defaultdict

def luhn_ok(digits: str) -> bool:
    s, alt = 0, False
    for ch in reversed([c for c in digits if c.isdigit()]):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9: d -= 9
        s += d; alt = not alt
    return s % 10 == 0

# Simple Verhoeff for Aadhaar (checksum commonly used in practice-like flows)
# This is a compact implementation; adequate for validation demo.
_d = [
 [0,1,2,3,4,5,6,7,8,9],
 [1,2,3,4,0,6,7,8,9,5],
 [2,3,4,0,1,7,8,9,5,6],
 [3,4,0,1,2,8,9,5,6,7],
 [4,0,1,2,3,9,5,6,7,8],
 [5,9,8,7,6,0,4,3,2,1],
 [6,5,9,8,7,1,0,4,3,2],
 [7,6,5,9,8,2,1,0,4,3],
 [8,7,6,5,9,3,2,1,0,4],
 [9,8,7,6,5,4,3,2,1,0]
]
_p = [
 [0,1,2,3,4,5,6,7,8,9],
 [1,5,7,6,2,8,3,0,9,4],
 [5,8,0,3,7,9,6,1,4,2],
 [8,9,1,6,0,4,3,5,2,7],
 [9,4,5,3,1,2,6,8,7,0],
 [4,2,8,6,5,7,3,9,0,1],
 [2,7,9,3,8,0,6,4,1,5],
 [7,0,4,6,9,1,3,2,5,8]
]
_inv = [0,4,3,2,1,5,6,7,8,9]

def verhoeff_ok(number: str) -> bool:
    c = 0
    digits = [int(x) for x in reversed(number) if x.isdigit()]
    for i, item in enumerate(digits):
        c = _d[c][_p[i % 8][item]]
    return c == 0
