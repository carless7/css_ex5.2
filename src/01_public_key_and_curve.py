#!/usr/bin/env python3
from common import *

_priv, pub_der, compressed, pub_point = load_private_and_public_der()
qx, qy = pub_point
print("Q1 - AP public key")
print("public_key_spki_der =", pub_der.hex())
print("Qx =", f"{qx:064x}")
print("Qy =", f"{qy:064x}")
print("compressed_point =", compressed.hex())
print("p =", f"{P256_P:064x}")
print("n =", f"{P256_N:064x}")
print("is_on_secp256r1 =", on_p256(pub_point))
