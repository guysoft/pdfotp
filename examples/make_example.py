#!/usr/bin/env python3
"""Rebuild examples/sample-letter.pdf.

A synthetic stand-in for the real thing: an ordinary one-page letter,
encrypted with AES-128 and the same permission bits a bank statement
carries, protected by a 6-digit code. No real data of any kind.

Self-contained: Python 3 standard library only (the AES-128 implementation
below is small and checked against the FIPS-197 test vector at startup).
"""
import hashlib
import os
import pathlib
import struct
import sys

PASSWORD = "996666"      # the 6-digit "SMS code"
OWNER_PASSWORD = PASSWORD
P_VALUE = -2620          # permission bits of the reference document
REVISION = 4
KEY_BITS = 128
ID_BYTES = 16

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "sample-letter.pdf"

PADDING = bytes([
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56,
    0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80,
    0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A])

LINES = [
    "EXAMPLE LETTER - NOT A REAL DOCUMENT",
    "",
    "Dear customer,",
    "",
    "Attached please find the information you asked for.",
    "The password needed to open this file was sent to your",
    "mobile phone as a 6-digit code, and it never arrived.",
    "That is the whole point of this sample: the code is",
    "996666, and recovering it takes a couple of seconds",
    "with pdfotp.",
    "",
    "This file contains no personal data, no account numbers",
    "and no real institution. It was produced in New Jersey",
    "as a demonstration.",
    "",
    "This letter was encrypted. Now it is not. Hooray!",
    "",
    "Sincerely,",
    "Example Bank of New Jersey",
]

# ----------------------------------------------------------------- AES-128


def _build_sbox():
    p = q = 1
    box = [0] * 256
    while True:
        p = (p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = (q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6))
             ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)))
        box[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    box[0] = 0x63
    return box


SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def _expand_key(key):
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(11)]


def _encrypt_block(round_keys, block):
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        # ShiftRows (state is column-major: s[4*c + r])
        s = [s[(4 * ((c + r) % 4)) + r] for c in range(4) for r in range(4)]
        if rnd != 10:
            mixed = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                mixed += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = mixed
        s = [s[i] ^ round_keys[rnd][i] for i in range(16)]
    return bytes(s)


def aes128_cbc_encrypt(key, iv, data):
    keys = _expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = bytes(x ^ y for x, y in zip(data[i:i + 16], prev))
        prev = _encrypt_block(keys, block)
        out += prev
    return bytes(out)


# ------------------------------------------------------------ PDF crypto


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def pad32(password):
    return (password + PADDING)[:32]


def compute_o(owner, user, keylen=16):
    digest = hashlib.md5(pad32(owner)).digest()
    for _ in range(50):
        digest = hashlib.md5(digest).digest()
    key = digest[:keylen]
    out = rc4(key, pad32(user))
    for i in range(1, 20):
        out = rc4(bytes(b ^ i for b in key), out)
    return out


def compute_key(user, o_entry, p_value, document_id, keylen=16):
    digest = hashlib.md5(pad32(user) + o_entry + struct.pack("<I", p_value & 0xFFFFFFFF)
                         + document_id).digest()
    for _ in range(50):
        digest = hashlib.md5(digest[:keylen]).digest()
    return digest[:keylen]


def compute_u(key, document_id):
    digest = hashlib.md5(PADDING + document_id).digest()
    out = rc4(key, digest)
    for i in range(1, 20):
        out = rc4(bytes(b ^ i for b in key), out)
    return out + PADDING[:16]


def object_key(file_key, obj_num, generation=0):
    """ISO 32000-1, Algorithm 1: per-object key (AES adds the literal "sAlT")."""
    h = hashlib.md5(file_key + struct.pack("<I", obj_num)[:3]
                    + struct.pack("<I", generation)[:2])
    h.update(b"sAlT")
    return h.digest()[:min(len(file_key) + 5, 16)]


def encrypt_bytes(file_key, obj_num, data):
    padlen = 16 - len(data) % 16
    data += bytes([padlen]) * padlen
    iv = os.urandom(16)
    return iv + aes128_cbc_encrypt(object_key(file_key, obj_num), iv, data)


# ---------------------------------------------------------------- PDF build


def build_content_stream():
    out = ["BT", "/F1 13 Tf", "54 720 Td", "18 TL"]
    for line in LINES:
        escaped = line.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")
        if escaped:
            out.append(f"({escaped}) Tj")
        out.append("T*")
    out.append("ET")
    return ("\n".join(out) + "\n").encode("latin-1")


def build_pdf():
    doc_id = os.urandom(ID_BYTES)
    o_entry = compute_o(OWNER_PASSWORD.encode(), PASSWORD.encode())
    key = compute_key(PASSWORD.encode(), o_entry, P_VALUE, doc_id)
    u_entry = compute_u(key, doc_id)

    stream = encrypt_bytes(key, 4, build_content_stream())

    objects = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"),
        4: b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
           + stream + b"\nendstream",
        5: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        6: (b"<< /Filter /Standard /V 4 /R 4 /Length 128 /P "
            + str(P_VALUE).encode()
            + b" /O <" + o_entry.hex().encode() + b">"
            + b" /U <" + u_entry.hex().encode() + b">"
            + b" /CF << /StdCF << /CFM /AESV2 /Length 16 /AuthEvent /DocOpen >> >>"
            + b" /StmF /StdCF /StrF /StdCF >>"),
    }

    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode() + objects[num] + b"\nendobj\n"

    xref_at = len(out)
    size = max(objects) + 1
    out += f"xref\n0 {size}\n".encode() + b"0000000000 65535 f \n"
    for num in range(1, size):
        out += f"{offsets[num]:010d} 00000 n \n".encode()
    out += (b"trailer\n<< /Size " + str(size).encode()
            + b" /Root 1 0 R /Encrypt 6 0 R /ID [<" + doc_id.hex().encode()
            + b"><" + doc_id.hex().encode() + b">] >>\nstartxref\n"
            + str(xref_at).encode() + b"\n%%EOF\n")
    return bytes(out)


def selftest():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    got = _encrypt_block(_expand_key(key), plain)
    want = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    if got != want:
        raise SystemExit(f"AES self-test failed: {got.hex()}")


def main():
    selftest()
    OUT.write_bytes(build_pdf())
    print(f"wrote {OUT.relative_to(HERE.parent)} "
          f"(password {PASSWORD}, /R {REVISION}, /P {P_VALUE})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
