#!/usr/bin/env python3
import hashlib
import hmac
from common import *

v = sae_values()
keys = derive_sae_pk_keys()
confirm1 = parse_confirm(8632)
confirm2 = parse_confirm(8634)
np1 = v["np1_x"] + v["np1_y"]
np2 = v["np2_x"] + v["np2_y"]
calc1 = hmac.new(keys["kck"], confirm1["send_confirm"] + v["s1"] + np1 + v["s2"] + np2, hashlib.sha256).digest()
calc2 = hmac.new(keys["kck"], confirm2["send_confirm"] + v["s2"] + np2 + v["s1"] + np1, hashlib.sha256).digest()
print("Q6/Q9 - SAE confirm HMACs")
print("confirm1_received =", confirm1["confirm"].hex())
print("confirm1_calculated =", calc1.hex())
print("confirm1_ok =", confirm1["confirm"] == calc1)
print("confirm2_received =", confirm2["confirm"].hex())
print("confirm2_calculated =", calc2.hex())
print("confirm2_ok =", confirm2["confirm"] == calc2)
