#!/usr/bin/env python3
from common import *

res = decrypt_packet_8646()
pt = res["plaintext"]
print("Q10b - Decrypt packet 8646")
print("ccmp_header =", res["ccmp_header"].hex())
print("nonce =", res["nonce"].hex())
print("aad =", res["aad"].hex())
print("plaintext =", pt.hex())
print("llc_snap =", pt[:8].hex())
print("ethertype =", pt[6:8].hex())
print("ipv6_src =", pt[16:32].hex())
print("ipv6_dst =", pt[32:48].hex())
print("icmpv6_type =", pt[56])
