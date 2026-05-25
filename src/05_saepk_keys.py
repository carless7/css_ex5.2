#!/usr/bin/env python3
from common import *

keys = derive_sae_pk_keys()
print("Q5 - SAE-PK KCK, PMK and KEK")
print("keyseed =", keys["keyseed"].hex())
print("context/scalar_sum =", keys["context"].hex())
print("pmkid =", keys["pmkid"].hex())
print("KCK =", keys["kck"].hex())
print("PMK =", keys["pmk"].hex())
print("KEK =", keys["kek"].hex())
