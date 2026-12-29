#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/aesgcm.py — 纯标准库实现的 AES-256-GCM（含 NIST 向量自检）。

为什么不用 cryptography 包：bluebox 的运行时依赖只有 numpy / PyYAML / psutil，
不为了一个接口再拉一个带二进制轮子的加密库。接口用途是「短 JSON 信封」，
纯 Python 实现的性能足够。

只实现加密，不实现 AES 解密原语（GCM 解密用 CTR 模式同一个加密原语）。
"""

from __future__ import annotations

import struct

__all__ = ["encrypt", "decrypt", "selftest"]


def _gmul(a: int, b: int) -> int:
    """GF(2^8) 乘法（AES 域多项式 x^8+x^4+x^3+x+1）。"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox():
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gmul(i, j) == 1:
                inv[i] = j
                break
    box = []
    for i in range(256):
        s = inv[i]
        box.append(s ^ _rotl8(s, 1) ^ _rotl8(s, 2) ^ _rotl8(s, 3) ^ _rotl8(s, 4) ^ 0x63)
    return box


_SBOX = _build_sbox()


def _expand_key(key: bytes):
    if len(key) != 32:
        raise ValueError("AES-256 需要 32 字节密钥")
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        temp = w[i - 1][:]
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = _gmul(rcon, 2)
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [bytes(sum(w[4 * r:4 * r + 4], [])) for r in range(15)]


def _encrypt_block(block: bytes, rks) -> bytes:
    s = [block[i] ^ rks[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [_SBOX[b] for b in s]
        # ShiftRows（列主序状态）
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        if r != 14:
            out = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                out[4 * c] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
                out[4 * c + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
                out[4 * c + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
                out[4 * c + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
            s = out
        rk = rks[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i + 16].ljust(16, b"\x00")
        y = _gf128_mul(y ^ int.from_bytes(blk, "big"), h)
    return y


def _gctr(rks, icb: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray()
    counter = int.from_bytes(icb, "big")
    prefix = counter & ~0xFFFFFFFF
    ctr = counter & 0xFFFFFFFF
    for i in range(0, len(data), 16):
        block = _encrypt_block((prefix | ctr).to_bytes(16, "big"), rks)
        chunk = data[i:i + 16]
        out.extend(bytes(a ^ b for a, b in zip(chunk, block)))
        ctr = (ctr + 1) & 0xFFFFFFFF
    return bytes(out)


def _tag(rks, h: int, j0: bytes, aad: bytes, ct: bytes) -> bytes:
    def pad16(b: bytes) -> bytes:
        r = len(b) % 16
        return b + (b"\x00" * (16 - r) if r else b"")

    s = _ghash(h, pad16(aad) + pad16(ct) + struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    e_j0 = int.from_bytes(_encrypt_block(j0, rks), "big")
    return (s ^ e_j0).to_bytes(16, "big")


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> tuple:
    """返回 (ciphertext, tag)，nonce 必须 12 字节。"""
    if len(nonce) != 12:
        raise ValueError("nonce 必须 12 字节")
    rks = _expand_key(key)
    h = int.from_bytes(_encrypt_block(b"\x00" * 16, rks), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = _gctr(rks, (int.from_bytes(j0, "big") + 1).to_bytes(16, "big"), plaintext)
    return ct, _tag(rks, h, j0, aad, ct)


def decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """校验 tag 后解密；tag 不匹配抛 ValueError。"""
    if len(nonce) != 12 or len(tag) != 16:
        raise ValueError("nonce/tag 长度非法")
    rks = _expand_key(key)
    h = int.from_bytes(_encrypt_block(b"\x00" * 16, rks), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    expect = _tag(rks, h, j0, aad, ct)
    diff = 0
    for a, b in zip(tag, expect):
        diff |= a ^ b
    if diff != 0:
        raise ValueError("GCM tag 校验失败")
    return _gctr(rks, (int.from_bytes(j0, "big") + 1).to_bytes(16, "big"), ct)


def selftest() -> int:
    """NIST GCM 测试向量（AES-256）。返回通过数。"""
    checks = 0

    # Test Case 13: key=0^256, iv=0^96, pt=空, aad=空 -> tag
    key = b"\x00" * 32
    iv = b"\x00" * 12
    ct, tag = encrypt(key, iv, b"")
    assert ct == b"", "TC13 ct"
    assert tag.hex() == "530f8afbc74536b9a963b4f1c4cb738b", "TC13 tag " + tag.hex()
    checks += 1

    # Test Case 14: 16 字节 0 明文
    ct, tag = encrypt(key, iv, b"\x00" * 16)
    assert ct.hex() == "cea7403d4d606b6e074ec5d3baf39d18", "TC14 ct " + ct.hex()
    assert tag.hex() == "d0d1c8a799996bf0265b98b5d48ab919", "TC14 tag " + tag.hex()
    assert decrypt(key, iv, ct, tag) == b"\x00" * 16
    checks += 1

    # 往返 + 篡改检出
    k2 = bytes(range(32))
    n2 = bytes(range(12))
    msg = b'{"task_id":"t-1","kind":"status"}'
    ct, tag = encrypt(k2, n2, msg)
    assert decrypt(k2, n2, ct, tag) == msg
    bad = bytearray(tag)
    bad[0] ^= 1
    try:
        decrypt(k2, n2, ct, bytes(bad))
        raise AssertionError("篡改 tag 未被检出")
    except ValueError:
        pass
    checks += 1
    return checks


if __name__ == "__main__":
    print("aesgcm selftest passed:", selftest())
