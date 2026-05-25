#!/usr/bin/env python3
from common import *

v = sae_values()
pwe = v["pwe"]
print("Q2 - PWE/P point from log2")
print("P.x =", f"{pwe[0]:064x}")
print("P.y =", f"{pwe[1]:064x}")
print("is_on_secp256r1 =", on_p256(pwe))
