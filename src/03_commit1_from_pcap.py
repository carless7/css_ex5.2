#!/usr/bin/env python3
from common import *

c1 = parse_commit(8627)
np1 = (os2ip(c1["elem_x"]), os2ip(c1["elem_y"]))
s1 = os2ip(c1["scalar"])
print("Q3 - Commit 1 from pcap frame 8627")
print("auth_alg, auth_seq, status =", auth_info(8627))
print("group =", c1["group"])
print("s1 =", c1["scalar"].hex())
print("NP1.x =", c1["elem_x"].hex())
print("NP1.y =", c1["elem_y"].hex())
print("1 <= s1 <= n =", 1 <= s1 <= P256_N)
print("NP1_on_secp256r1 =", on_p256(np1))
