#!/usr/bin/env python3
import hashlib
from common import *

from cryptography.exceptions import InvalidSignature

keys = derive_sae_pk_keys()
parts = parse_confirm2_tail()
modifier = AESSIV(keys["kek"]).decrypt(parts["enc_modifier"], [])
data_tbs = build_data_tbs(modifier, parts["k_ap"])
_priv, _pub_der, _compressed, _pub_point = load_private_and_public_der()
public_key = _priv.public_key()
try:
    public_key.verify(parts["sig_ap"], data_tbs, ec.ECDSA(hashes.SHA256()))
    sig_ok = True
except InvalidSignature:
    sig_ok = False

print("Q7/Q8 - Confirm2 modifier and AP signature")
print("encModifier =", parts["enc_modifier"].hex())
print("Modifier =", modifier.hex())
print("K_AP =", parts["k_ap"].hex())
print("sigAP =", parts["sig_ap"].hex())
print("dataTBS =", data_tbs.hex())
print("sha256(dataTBS) =", hashlib.sha256(data_tbs).hexdigest())
print("sigAP_ok =", sig_ok)
