"""
Pure-Python implementation of the Data Encryption Standard (DES - FIPS 46-3),
along with educational security-analysis utilities:
- Round-by-round Feistel trace
- Avalanche effect measurement (plaintext or key 1-bit flip)
- Reduced-key brute-force attack simulation
- Full 56-bit key exhaustion time estimation
"""

from __future__ import annotations

import base64
import os
import time
from dataclasses import dataclass
from typing import Callable

# ---------------------------------------------------------------------------
# Standard DES Tables (1-indexed bit positions per FIPS 46-3)
# ---------------------------------------------------------------------------

IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

E_TABLE = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

P_TABLE = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]

PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

S_BOXES = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]


def _permute(value: int, table: list[int], in_bits: int) -> int:
    """Permute bits of `value` (MSB-first, 1-indexed `table`) from `in_bits`."""
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def _rotl28(val: int, shifts: int) -> int:
    """Rotate a 28-bit integer left by `shifts` bits."""
    return ((val << shifts) | (val >> (28 - shifts))) & 0x0FFFFFFF


def _feistel(r: int, subkey: int) -> int:
    """DES Feistel function f(R, K) operating on 32-bit R and 48-bit subkey."""
    expanded = _permute(r, E_TABLE, 32)
    xored = expanded ^ subkey

    s_out = 0
    for i in range(8):
        # Extract 6-bit chunk from MSB to LSB
        chunk = (xored >> (42 - 6 * i)) & 0x3F
        row = ((chunk & 0x20) >> 4) | (chunk & 0x01)
        col = (chunk >> 1) & 0x0F
        s_out = (s_out << 4) | S_BOXES[i][row][col]

    return _permute(s_out, P_TABLE, 32)


def generate_subkeys(key_bytes: bytes) -> list[int]:
    """Generate the 16 48-bit DES round subkeys from an 8-byte key."""
    if len(key_bytes) != 8:
        raise ValueError("DES key must be exactly 8 bytes (64 bits).")
    key_int = int.from_bytes(key_bytes, "big")
    perm56 = _permute(key_int, PC1, 64)
    c = (perm56 >> 28) & 0x0FFFFFFF
    d = perm56 & 0x0FFFFFFF

    subkeys: list[int] = []
    for shift in SHIFT_SCHEDULE:
        c = _rotl28(c, shift)
        d = _rotl28(d, shift)
        cd = (c << 28) | d
        subkeys.append(_permute(cd, PC2, 56))
    return subkeys


def des_block(
    block: bytes,
    subkeys: list[int],
    decrypt: bool = False,
    trace: bool = False,
) -> tuple[bytes, list[tuple[int, int]]]:
    """
    Encrypt or decrypt a single 8-byte block using precomputed subkeys.
    Returns (8-byte output, optional list of (L_i, R_i) per round).
    """
    if len(block) != 8:
        raise ValueError("DES block must be exactly 8 bytes.")

    block_int = int.from_bytes(block, "big")
    ip_val = _permute(block_int, IP, 64)
    left = (ip_val >> 32) & 0xFFFFFFFF
    right = ip_val & 0xFFFFFFFF

    keys = subkeys[::-1] if decrypt else subkeys
    rounds: list[tuple[int, int]] = []

    for k in keys:
        new_left = right
        new_right = left ^ _feistel(right, k)
        left, right = new_left, new_right
        if trace:
            rounds.append((left, right))

    # Final swap (R16 || L16) before FP
    combined = (right << 32) | left
    out_int = _permute(combined, FP, 64)
    return out_int.to_bytes(8, "big"), rounds


# ---------------------------------------------------------------------------
# Key normalization & PKCS#7 padding
# ---------------------------------------------------------------------------

def normalize_key(key_input: str, key_format: str = "text") -> bytes:
    """
    Convert user key input into an 8-byte DES key.
    - 'text': UTF-8 encoded, padded with '\\0' or truncated to 8 bytes.
    - 'hex': 16 hex characters (spaces/colons ignored) -> 8 bytes.
    """
    if key_format == "hex":
        cleaned = key_input.replace(" ", "").replace(":", "").strip()
        if len(cleaned) != 16:
            raise ValueError("Hex key must be exactly 16 hex characters (8 bytes).")
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError("Hex key contains invalid hexadecimal characters.") from exc

    raw = key_input.encode("utf-8")
    if len(raw) == 0:
        raise ValueError("Key cannot be empty.")
    if len(raw) < 8:
        return raw.ljust(8, b"\x00")
    return raw[:8]


def pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 8) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid ciphertext length for PKCS#7 unpadding.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid padding (wrong key or corrupted ciphertext).")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding bytes (wrong key or corrupted ciphertext).")
    return data[:-pad_len]


# ---------------------------------------------------------------------------
# High-level Encrypt / Decrypt (ECB & CBC)
# ---------------------------------------------------------------------------

def encrypt_message(
    plaintext: str,
    key_bytes: bytes,
    mode: str = "CBC",
    output_format: str = "hex",
) -> str:
    """Encrypt a UTF-8 string with DES (ECB or CBC) and return Hex or Base64."""
    subkeys = generate_subkeys(key_bytes)
    padded = pkcs7_pad(plaintext.encode("utf-8"), 8)
    blocks = [padded[i:i + 8] for i in range(0, len(padded), 8)]

    mode_upper = mode.upper()
    if mode_upper == "CBC":
        iv = os.urandom(8)
        prev = iv
        out_chunks = [iv]
        for blk in blocks:
            xored = bytes(a ^ b for a, b in zip(blk, prev))
            enc, _ = des_block(xored, subkeys, decrypt=False)
            out_chunks.append(enc)
            prev = enc
        raw_out = b"".join(out_chunks)
    elif mode_upper == "ECB":
        out_chunks = [des_block(blk, subkeys, decrypt=False)[0] for blk in blocks]
        raw_out = b"".join(out_chunks)
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    if output_format.lower() == "base64":
        return base64.b64encode(raw_out).decode("ascii")
    return raw_out.hex()


def decrypt_message(
    ciphertext: str,
    key_bytes: bytes,
    mode: str = "CBC",
    input_format: str = "hex",
) -> str:
    """Decrypt Hex or Base64 ciphertext with DES (ECB or CBC) into UTF-8 text."""
    cleaned = ciphertext.strip()
    if not cleaned:
        raise ValueError("Ciphertext cannot be empty.")

    try:
        if input_format.lower() == "base64":
            raw = base64.b64decode(cleaned, validate=True)
        else:
            raw = bytes.fromhex(cleaned.replace(" ", ""))
    except Exception as exc:
        raise ValueError(f"Invalid {input_format.upper()} ciphertext.") from exc

    if len(raw) == 0 or len(raw) % 8 != 0:
        raise ValueError("Ciphertext byte length must be a non-zero multiple of 8.")

    subkeys = generate_subkeys(key_bytes)
    mode_upper = mode.upper()

    if mode_upper == "CBC":
        if len(raw) < 16:
            raise ValueError("CBC ciphertext must include an 8-byte IV plus at least 1 block.")
        iv = raw[:8]
        ct_blocks = [raw[i:i + 8] for i in range(8, len(raw), 8)]
        prev = iv
        pt_chunks = []
        for blk in ct_blocks:
            dec, _ = des_block(blk, subkeys, decrypt=True)
            pt_chunks.append(bytes(a ^ b for a, b in zip(dec, prev)))
            prev = blk
        padded_pt = b"".join(pt_chunks)
    elif mode_upper == "ECB":
        ct_blocks = [raw[i:i + 8] for i in range(0, len(raw), 8)]
        padded_pt = b"".join(des_block(blk, subkeys, decrypt=True)[0] for blk in ct_blocks)
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    unpadded = pkcs7_unpad(padded_pt, 8)
    try:
        return unpadded.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Decrypted bytes are not valid UTF-8 (likely wrong key).") from exc


# ---------------------------------------------------------------------------
# Security Analysis: Avalanche Effect
# ---------------------------------------------------------------------------

@dataclass
class AvalancheResult:
    original_ct_hex: str
    modified_ct_hex: str
    bits_changed: int
    total_bits: int
    percent_changed: float
    round_diffs: list[int]  # Hamming distance after each of the 16 rounds


def _hamming_distance_int(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def flip_one_bit(data: bytes, bit_index: int = 0) -> bytes:
    """Flip a single bit (0 = MSB of first byte) in `data`."""
    if not data:
        raise ValueError("Data cannot be empty.")
    byte_idx = (bit_index // 8) % len(data)
    bit_in_byte = 7 - (bit_index % 8)
    arr = bytearray(data)
    arr[byte_idx] ^= 1 << bit_in_byte
    return bytes(arr)


def measure_avalanche(
    plaintext_block_str: str,
    key_bytes: bytes,
    target: str = "plaintext",
    bit_index: int = 0,
) -> AvalancheResult:
    """
    Encrypt a single 8-byte block (padded/truncated) and compare against
    a 1-bit-flipped plaintext or 1-bit-flipped key.
    """
    raw_pt = plaintext_block_str.encode("utf-8")
    block = raw_pt[:8].ljust(8, b"\x00")

    subkeys1 = generate_subkeys(key_bytes)
    ct1, rounds1 = des_block(block, subkeys1, decrypt=False, trace=True)

    if target == "key":
        mod_key = flip_one_bit(key_bytes, bit_index)
        subkeys2 = generate_subkeys(mod_key)
        ct2, rounds2 = des_block(block, subkeys2, decrypt=False, trace=True)
    else:
        mod_block = flip_one_bit(block, bit_index)
        ct2, rounds2 = des_block(mod_block, subkeys1, decrypt=False, trace=True)

    round_diffs = [
        _hamming_distance_int((l1 << 32) | r1, (l2 << 32) | r2)
        for (l1, r1), (l2, r2) in zip(rounds1, rounds2)
    ]

    ct1_int = int.from_bytes(ct1, "big")
    ct2_int = int.from_bytes(ct2, "big")
    bits_changed = _hamming_distance_int(ct1_int, ct2_int)
    total_bits = 64

    return AvalancheResult(
        original_ct_hex=ct1.hex(),
        modified_ct_hex=ct2.hex(),
        bits_changed=bits_changed,
        total_bits=total_bits,
        percent_changed=(bits_changed / total_bits) * 100.0,
        round_diffs=round_diffs,
    )


# ---------------------------------------------------------------------------
# Security Analysis: Reduced-Key Brute-Force & Full 56-bit Estimation
# ---------------------------------------------------------------------------

def key_from_56bit_int(val56: int) -> bytes:
    """
    Pack a 56-bit integer into an 8-byte DES key by inserting a dummy
    parity bit (LSB = 0) into each of the 8 bytes.
    """
    out = bytearray(8)
    for i in range(8):
        # Take 7 bits per byte from MSB to LSB
        seven_bits = (val56 >> (49 - 7 * i)) & 0x7F
        out[i] = seven_bits << 1
    return bytes(out)


@dataclass
class BruteForceResult:
    found: bool
    recovered_key_hex: str
    recovered_plaintext: str
    attempts: int
    total_keyspace: int
    elapsed_seconds: float
    keys_per_second: float


def run_reduced_brute_force(
    sample_plaintext: str,
    bit_width: int,
    progress_cb: Callable[[int, int], None] | None = None,
    stop_flag: Callable[[], bool] | None = None,
) -> BruteForceResult:
    """
    Encrypt `sample_plaintext` (first 8 bytes, padded) with a secret random
    `bit_width`-bit key (remaining 56 - bit_width bits fixed to 0), then
    brute-force the key space [0, 2**bit_width).
    """
    if bit_width < 4 or bit_width > 20:
        raise ValueError("bit_width must be between 4 and 20 for interactive demo.")

    total_keyspace = 1 << bit_width
    secret_val = int.from_bytes(os.urandom(4), "big") % total_keyspace
    secret_key = key_from_56bit_int(secret_val)

    pt_block = sample_plaintext.encode("utf-8")[:8].ljust(8, b"\x00")
    subkeys_secret = generate_subkeys(secret_key)
    target_ct, _ = des_block(pt_block, subkeys_secret, decrypt=False)

    start = time.perf_counter()
    attempts = 0
    found = False
    recovered_key = b""
    recovered_pt = ""

    for candidate in range(total_keyspace):
        if stop_flag and stop_flag():
            break
        attempts += 1
        cand_key = key_from_56bit_int(candidate)
        cand_subkeys = generate_subkeys(cand_key)
        cand_ct, _ = des_block(pt_block, cand_subkeys, decrypt=False)
        if cand_ct == target_ct:
            found = True
            recovered_key = cand_key
            dec_block, _ = des_block(target_ct, cand_subkeys, decrypt=True)
            recovered_pt = dec_block.rstrip(b"\x00").decode("utf-8", errors="replace")
            break
        if progress_cb and (attempts & 0xFF) == 0:
            progress_cb(attempts, total_keyspace)

    elapsed = max(time.perf_counter() - start, 1e-9)
    if progress_cb:
        progress_cb(attempts, total_keyspace)

    return BruteForceResult(
        found=found,
        recovered_key_hex=recovered_key.hex() if found else "",
        recovered_plaintext=recovered_pt,
        attempts=attempts,
        total_keyspace=total_keyspace,
        elapsed_seconds=elapsed,
        keys_per_second=attempts / elapsed,
    )


def format_duration(seconds: float) -> str:
    """Format a duration in seconds into human-readable units."""
    if seconds < 1:
        return f"{seconds * 1000:.2f} ms"
    if seconds < 60:
        return f"{seconds:.2f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.2f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.2f} hours"
    days = hours / 24
    if days < 365.25:
        return f"{days:.2f} days"
    years = days / 365.25
    if years < 1_000_000:
        return f"{years:,.2f} years"
    return f"{years:.3e} years"


def estimate_full_56bit_times(measured_keys_per_sec: float) -> list[tuple[str, float, str, str]]:
    """
    Return rows of (Scenario, Keys/sec, Average time (2^55), Worst-case time (2^56)).
    """
    avg_keys = float(1 << 55)
    max_keys = float(1 << 56)

    scenarios = [
        ("This Python Demo (1 thread)", max(measured_keys_per_sec, 1.0)),
        ("Modern Multi-Core CPU (C/SIMD, ~10M keys/s)", 10_000_000.0),
        ("EFF 'Deep Crack' (1998 ASIC, ~90B keys/s)", 90_000_000_000.0),
        ("Modern GPU / FPGA Cluster (~1T keys/s)", 1_000_000_000_000.0),
    ]
    rows = []
    for label, rate in scenarios:
        rows.append((
            label,
            rate,
            format_duration(avg_keys / rate),
            format_duration(max_keys / rate),
        ))
    return rows
