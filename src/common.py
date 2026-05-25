#!/usr/bin/env python3
"""Helpers for the WPA3 SAE-PK exercise."""
from __future__ import annotations

import hashlib
import hmac
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESSIV
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUTPUTS = ROOT / "outputs"
LOG2 = DATA / "log2"
PCAP = DATA / "log2.pcapng"
PK = DATA / "pk2.pem"

# NIST P-256 / secp256r1 parameters
P256_P = int("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
P256_A = P256_P - 3
P256_B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
P256_N = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
Point = tuple[int, int] | None


def hx(data: bytes) -> str:
    return data.hex()


def bhex(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", "").replace("\n", ""))


def i2osp(x: int, length: int = 32) -> bytes:
    return x.to_bytes(length, "big")


def os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")


def on_p256(point: tuple[int, int]) -> bool:
    x, y = point
    return 0 <= x < P256_P and 0 <= y < P256_P and (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def inv_mod(x: int) -> int:
    return pow(x % P256_P, -1, P256_P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p1 == p2:
        lam = ((3 * x1 * x1 + P256_A) * inv_mod(2 * y1)) % P256_P
    else:
        lam = ((y2 - y1) * inv_mod(x2 - x1)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return x3, y3


def point_mul(k: int, point: tuple[int, int]) -> Point:
    k %= P256_N
    result: Point = None
    addend: Point = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def sha256_prf(key: bytes, label: bytes, data: bytes, out_len: int) -> bytes:
    """hostapd sha256_prf(): HMAC-SHA256(counter_le16 || label || data || len_bits_le16)."""
    out = b""
    counter = 1
    length_le = (out_len * 8).to_bytes(2, "little")
    while len(out) < out_len:
        msg = counter.to_bytes(2, "little") + label + data + length_le
        out += hmac.new(key, msg, hashlib.sha256).digest()
        counter += 1
    return out[:out_len]


def aes_cmac_128(key: bytes, data: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()[:16]


def hexdump_from_log(label: str, occurrence: int = 1) -> bytes:
    """Extract `label - hexdump(len=...): aa bb ...` from log2."""
    text = LOG2.read_text(errors="replace")
    pattern = re.compile(re.escape(label) + r"[^\n]*hexdump(?:_ascii)?\(len=\d+\):\s*([0-9a-fA-F ]+)")
    matches = pattern.findall(text)
    if len(matches) < occurrence:
        raise ValueError(f"Could not find occurrence {occurrence} for label: {label}")
    return bytes.fromhex(matches[occurrence - 1])


@dataclass
class Frame:
    number: int
    raw: bytes      # full captured packet: radiotap + 802.11
    mac: bytes      # 802.11 frame only


def pcapng_frames(path: Path = PCAP) -> Iterator[Frame]:
    """Minimal PCAPNG reader for Enhanced Packet Blocks with radiotap link type."""
    data = path.read_bytes()
    off = 0
    endian = "<"
    number = 0
    while off + 12 <= len(data):
        block_type = int.from_bytes(data[off:off + 4], "little")
        block_len = int.from_bytes(data[off + 4:off + 8], "little")
        if block_len < 12 or off + block_len > len(data):
            raise ValueError(f"Invalid pcapng block at offset {off}")
        body = data[off + 8:off + block_len - 4]
        if block_type == 0x0A0D0D0A:
            endian = "<" if body[:4] == b"\x4d\x3c\x2b\x1a" else ">"
        elif block_type == 0x00000006:
            _iface, _tsh, _tsl, cap_len, _orig_len = struct.unpack(endian + "IIIII", body[:20])
            raw = body[20:20 + cap_len]
            number += 1
            rt_len = int.from_bytes(raw[2:4], "little")
            yield Frame(number, raw, raw[rt_len:])
        off += block_len


def get_frame(number: int) -> Frame:
    for frame in pcapng_frames():
        if frame.number == number:
            return frame
    raise ValueError(f"Frame {number} not found")


def fc_type_subtype(mac: bytes) -> tuple[int, int, int]:
    fc = int.from_bytes(mac[:2], "little")
    return fc, (fc >> 2) & 0x3, (fc >> 4) & 0xf


def auth_fixed_and_sae_payload(frame_no: int) -> tuple[bytes, bytes]:
    mac = get_frame(frame_no).mac
    fc, typ, subtype = fc_type_subtype(mac)
    if not (typ == 0 and subtype == 11):
        raise ValueError(f"Frame {frame_no} is not an 802.11 authentication frame")
    return mac[24:30], mac[30:]


def auth_info(frame_no: int) -> tuple[int, int, int]:
    fixed, _payload = auth_fixed_and_sae_payload(frame_no)
    return struct.unpack("<HHH", fixed)


def parse_commit(frame_no: int) -> dict[str, bytes | int]:
    """Parse an SAE commit. Payload = group(2) || scalar(32) || element x(32) || element y(32)."""
    fixed, payload = auth_fixed_and_sae_payload(frame_no)
    group = int.from_bytes(payload[:2], "little")
    scalar = payload[2:34]
    elem_x = payload[34:66]
    elem_y = payload[66:98]
    return {"fixed": fixed, "group": group, "scalar": scalar, "elem_x": elem_x, "elem_y": elem_y}


def parse_confirm(frame_no: int) -> dict[str, bytes | int]:
    fixed, payload = auth_fixed_and_sae_payload(frame_no)
    return {"fixed": fixed, "send_confirm": payload[:2], "confirm": payload[2:34], "tail": payload[34:]}


def data_payload(mac: bytes) -> bytes:
    fc, typ, subtype = fc_type_subtype(mac)
    if typ != 2:
        raise ValueError("Not a data frame")
    off = 24
    to_ds = (fc >> 8) & 1
    from_ds = (fc >> 9) & 1
    if to_ds and from_ds:
        off = 30
    qos = (subtype & 0x8) != 0
    if qos:
        off += 2
    return mac[off:]


def eapol_payload(frame_no: int) -> bytes:
    payload = data_payload(get_frame(frame_no).mac)
    llc_snap = payload[:8]
    if llc_snap != bytes.fromhex("aaaa03000000888e"):
        raise ValueError(f"Frame {frame_no} does not contain EAPOL LLC/SNAP")
    return payload[8:]


def parse_eapol_key(eapol: bytes) -> dict[str, bytes | int]:
    return {
        "version": eapol[0],
        "type": eapol[1],
        "length": int.from_bytes(eapol[2:4], "big"),
        "descriptor_type": eapol[4],
        "key_info": int.from_bytes(eapol[5:7], "big"),
        "key_length": int.from_bytes(eapol[7:9], "big"),
        "replay_counter": eapol[9:17],
        "nonce": eapol[17:49],
        "iv": eapol[49:65],
        "rsc": eapol[65:73],
        "key_id": eapol[73:81],
        "mic": eapol[81:97],
        "key_data_length": int.from_bytes(eapol[97:99], "big"),
        "key_data": eapol[99:],
    }


def zero_mic_eapol(eapol: bytes) -> bytes:
    return eapol[:81] + b"\x00" * 16 + eapol[97:]


def load_private_and_public_der() -> tuple[ec.EllipticCurvePrivateKey, bytes, bytes, tuple[int, int]]:
    private_key = serialization.load_pem_private_key(PK.read_bytes(), password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError("pk2.pem is not an EC private key")
    public_key = private_key.public_key()
    pub_der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    compressed_point = public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    nums = public_key.public_numbers()
    return private_key, pub_der, compressed_point, (nums.x, nums.y)


def sae_values() -> dict[str, bytes | int | tuple[int, int]]:
    c1 = parse_commit(8627)
    c2 = parse_commit(8630)
    pwe_x = hexdump_from_log("SAE: PWE.x")
    pwe_y = hexdump_from_log("SAE: PWE.y")
    r2 = hexdump_from_log("SAE: random (private)")
    return {
        "pwe": (os2ip(pwe_x), os2ip(pwe_y)),
        "s1": c1["scalar"],
        "np1_x": c1["elem_x"],
        "np1_y": c1["elem_y"],
        "s2": c2["scalar"],
        "np2_x": c2["elem_x"],
        "np2_y": c2["elem_y"],
        "r2": r2,
    }


def derive_sae_pk_keys() -> dict[str, bytes]:
    v = sae_values()
    pwe = v["pwe"]
    s1 = os2ip(v["s1"])
    r2 = os2ip(v["r2"])
    np1 = (os2ip(v["np1_x"]), os2ip(v["np1_y"]))
    shared_point = point_mul(r2, point_add(point_mul(s1, pwe), np1))
    if shared_point is None:
        raise ValueError("invalid shared point")
    k = i2osp(shared_point[0])
    keyseed = hmac.new(b"\x00" * 32, k, hashlib.sha256).digest()
    context = ((os2ip(v["s1"]) + os2ip(v["s2"])) % P256_N).to_bytes(32, "big")
    keys = sha256_prf(keyseed, b"SAE-PK keys", context, 96)
    return {
        "k": k,
        "keyseed": keyseed,
        "context": context,
        "pmkid": context[:16],
        "kck": keys[:32],
        "pmk": keys[32:64],
        "kek": keys[64:96],
    }


def parse_confirm2_tail() -> dict[str, bytes]:
    tail = parse_confirm(8634)["tail"]
    pos = 0
    elems: list[tuple[int, bytes]] = []
    while pos + 2 <= len(tail):
        eid = tail[pos]
        length = tail[pos + 1]
        body = tail[pos + 2:pos + 2 + length]
        elems.append((eid, body))
        pos += 2 + length
    # Expected: extension element with K_AP, extension element with signature, vendor element with encrypted modifier.
    kap = elems[0][1][2:]       # ext-id + pk-type are skipped
    sig_ap = elems[1][1][1:]    # ext-id skipped
    enc_modifier = elems[2][1][4:]  # OUI/type skipped
    return {"tail": tail, "k_ap": kap, "sig_ap": sig_ap, "enc_modifier": enc_modifier}


def build_data_tbs(modifier: bytes, k_ap: bytes) -> bytes:
    v = sae_values()
    ap_bssid = bytes.fromhex("000da30b150c")
    sta_mac = bytes.fromhex("e8de27168223")
    return (
        v["np2_x"] + v["np2_y"] +
        v["np1_x"] + v["np1_y"] +
        v["s2"] + v["s1"] +
        modifier + k_ap + ap_bssid + sta_mac
    )


def derive_ptk_gtk_tk() -> dict[str, bytes]:
    keys = derive_sae_pk_keys()
    eapols = {no: eapol_payload(no) for no in (8637, 8639, 8641, 8643)}
    k1 = parse_eapol_key(eapols[8637])
    k2 = parse_eapol_key(eapols[8639])
    k3 = parse_eapol_key(eapols[8641])
    ap = bytes.fromhex("000da30b150c")
    sta = bytes.fromhex("e8de27168223")
    anonce = k1["nonce"]
    snonce = k2["nonce"]
    context = min(ap, sta) + max(ap, sta) + min(anonce, snonce) + max(anonce, snonce)
    ptk = sha256_prf(keys["pmk"], b"Pairwise key expansion", context, 48)
    ptk_kck, ptk_kek, tk = ptk[:16], ptk[16:32], ptk[32:48]
    mic2 = aes_cmac_128(ptk_kck, zero_mic_eapol(eapols[8639]))
    mic3 = aes_cmac_128(ptk_kck, zero_mic_eapol(eapols[8641]))
    mic4 = aes_cmac_128(ptk_kck, zero_mic_eapol(eapols[8643]))
    unwrapped = aes_key_unwrap(ptk_kek, k3["key_data"])
    gtk = b""
    pos = 0
    while pos + 2 <= len(unwrapped):
        eid = unwrapped[pos]
        length = unwrapped[pos + 1]
        body = unwrapped[pos + 2:pos + 2 + length]
        if eid == 0xDD and body.startswith(bytes.fromhex("000fac01")):
            gtk = body[6:22]
            break
        pos += 2 + length
    if not gtk:
        raise ValueError("GTK KDE not found")
    return {
        "eapol1": eapols[8637], "eapol2": eapols[8639], "eapol3": eapols[8641], "eapol4": eapols[8643],
        "anonce": anonce, "snonce": snonce, "ptk": ptk, "ptk_kck": ptk_kck, "ptk_kek": ptk_kek,
        "tk": tk, "gtk": gtk, "mic2": mic2, "mic3": mic3, "mic4": mic4,
        "rx_mic2": k2["mic"], "rx_mic3": k3["mic"], "rx_mic4": parse_eapol_key(eapols[8643])["mic"],
        "unwrapped_key_data": unwrapped,
    }


def decrypt_packet_8646() -> dict[str, bytes]:
    ptk = derive_ptk_gtk_tk()
    mac = get_frame(8646).mac
    payload = data_payload(mac)
    ccmp = payload[:8]
    encrypted = payload[8:]
    pn = bytes([ccmp[7], ccmp[6], ccmp[5], ccmp[4], ccmp[1], ccmp[0]])
    # Non-QoS data frame. The class material uses FrameControl || A1 || A2 || A3 || 0x0000.
    aad = mac[:2] + mac[4:22] + b"\x00\x00"
    nonce = b"\x00" + mac[10:16] + pn
    plaintext = AESCCM(ptk["tk"], tag_length=8).decrypt(nonce, encrypted, aad)
    return {"ccmp_header": ccmp, "nonce": nonce, "aad": aad, "plaintext": plaintext}
