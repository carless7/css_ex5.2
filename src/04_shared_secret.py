#!/usr/bin/env python3
from common import *

v = sae_values()
keys = derive_sae_pk_keys()
print("Q4 - SAE shared secret from AP point of view")
print("r2 =", v["r2"].hex())
print("k =", keys["k"].hex())
