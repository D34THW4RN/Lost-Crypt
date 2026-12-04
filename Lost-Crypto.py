#!/usr/bin/env python3
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import sys
import os
from typing import List, Optional, Tuple

os.system("clear" if os.name == "posix" else "cls")
os.system("title Lost-Crypto")


PURPLE = "\033[95m"
BOLD   = "\033[1m"
RESET  = "\033[0m"
DIM    = "\033[2m"

def P(text: str = "", end: str = "\n") -> None:
    """Print in purple."""
    sys.stdout.write(f"{PURPLE}{text}{RESET}{end}")
    sys.stdout.flush()

def clear() -> None:
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()

BANNER = r"""                                                                        
        ▄█        ▄██████▄     ▄████████     ███                                
       ███       ███    ███   ███    ███ ▀█████████▄                            
       ███       ███    ███   ███    █▀     ▀███▀▀██                            
       ███       ███    ███   ███            ███   ▀                            
       ███       ███    ███ ▀███████████     ███                                
       ███       ███    ███          ███     ███                                
       ███▌    ▄ ███    ███    ▄█    ███     ███                                
       █████▄▄██  ▀██████▀   ▄████████▀     ▄████▀         

       Made By D34THW4RN                              
"""

def xor_crypt(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key must not be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def rot13(text: str) -> str:
    def _r(c: str) -> str:
        if "a" <= c <= "z":
            return chr((ord(c) - ord("a") + 13) % 26 + ord("a"))
        if "A" <= c <= "Z":
            return chr((ord(c) - ord("A") + 13) % 26 + ord("A"))
        return c
    return "".join(_r(c) for c in text)

def to_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")

def from_base64(text: str) -> bytes:
    s = re.sub(r"\s+", "", text)
    # fix missing padding
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    return base64.b64decode(s, validate=False)

def to_binary(data: bytes, group: int = 8) -> str:
    bits = "".join(f"{b:08b}" for b in data)
    if group > 0:
        return " ".join(bits[i:i+group] for i in range(0, len(bits), group))
    return bits

def from_binary(text: str) -> bytes:
    bits = re.sub(r"[^01]", "", text)
    if not bits:
        raise ValueError("No binary digits found")
    # pad to multiple of 8
    if len(bits) % 8:
        bits = bits.zfill(len(bits) + (8 - len(bits) % 8))
    return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))

HASH_ALGOS = {
    "1": ("MD5",    hashlib.md5),
    "2": ("SHA1",   hashlib.sha1),
    "3": ("SHA256", hashlib.sha256),
    "4": ("SHA512", hashlib.sha512),
    "5": ("BLAKE2b",hashlib.blake2b),
}

def hash_data(data: bytes, algo_key: str) -> str:
    name, fn = HASH_ALGOS[algo_key]
    return fn(data).hexdigest()

def try_b64(s: str) -> Optional[bytes]:
    try:
        raw = from_base64(s)
        if len(raw) == 0:
            return None
        return raw
    except Exception:
        return None

def try_bin(s: str) -> Optional[bytes]:
    try:
        clean = re.sub(r"[^01]", "", s)
        if len(clean) < 8 or len(clean) % 8 != 0:
            return None
        return from_binary(s)
    except Exception:
        return None

def try_rot13(s: str) -> Optional[str]:
    if not s or not any(c.isalpha() for c in s):
        return None
    return rot13(s)

def is_mostly_printable(b: bytes, threshold: float = 0.85) -> bool:
    if not b:
        return False
    printable = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return (printable / len(b)) >= threshold

def multi_layer_decode(blob: str, max_depth: int = 8) -> List[Tuple[str, str]]:
    """
    Automatically peel Base64 / Binary / ROT13 layers.
    Returns list of (layer_description, result_as_text_or_hex).
    """
    chain: List[Tuple[str, str]] = []
    current = blob.strip()

    for depth in range(max_depth):
        progressed = False

        # 1. Base64
        raw = try_b64(current)
        if raw is not None and (is_mostly_printable(raw) or len(raw) < len(current) * 0.9):
            try:
                text = raw.decode("utf-8")
                chain.append((f"L{depth+1} Base64 → UTF-8", text))
                current = text
                progressed = True
                continue
            except UnicodeDecodeError:
                chain.append((f"L{depth+1} Base64 → bytes", raw.hex()))
                current = raw.hex()
                progressed = True
                continue

        raw = try_bin(current)
        if raw is not None:
            try:
                text = raw.decode("utf-8")
                chain.append((f"L{depth+1} Binary → UTF-8", text))
                current = text
                progressed = True
                continue
            except UnicodeDecodeError:
                chain.append((f"L{depth+1} Binary → bytes", raw.hex()))
                current = raw.hex()
                progressed = True
                continue

        r = try_rot13(current)
        if r is not None and r != current:
            chain.append((f"L{depth+1} ROT13", r))
            current = r
            progressed = True
            continue

        if not progressed:
            break

    if not chain:
        chain.append(("No layer detected", current))
    return chain

def ask(prompt: str) -> str:
    P(f"{prompt}", end="")
    try:
        return input().strip()
    except (EOFError, KeyboardInterrupt):
        P("\n")
        sys.exit(0)

def ask_multiline(prompt: str) -> str:
    P(prompt)
    P("(finish with an empty line)")
    lines = []
    while True:
        try:
            line = input()
        except (EOFError, KeyboardInterrupt):
            P("\n")
            sys.exit(0)
        if line == "":
            break
        lines.append(line)
    return "\n".join(lines)

def ask_key() -> bytes:
    k = ask("Key / password : ")
    return k.encode("utf-8")

def to_bytes(s: str) -> bytes:
    return s.encode("utf-8")

def safe_display(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex()

def do_encode_xor() -> None:
    text = ask("Plaintext     : ")
    key  = ask_key()
    out  = xor_crypt(to_bytes(text), key)
    P(f"\nXOR result (hex) : {out.hex()}")
    P(f"XOR result (b64) : {to_base64(out)}")

def do_decode_xor() -> None:
    P("Input format:  1) hex   2) base64   3) raw text")
    fmt = ask("Choice [1]    : ") or "1"
    data_s = ask("Cipher data  : ")
    key = ask_key()
    try:
        if fmt == "2":
            data = from_base64(data_s)
        elif fmt == "3":
            data = to_bytes(data_s)
        else:
            data = bytes.fromhex(re.sub(r"\s+", "", data_s))
        out = xor_crypt(data, key)
        P(f"\nDecrypted     : {safe_display(out)}")
        P(f"Hex           : {out.hex()}")
    except Exception as e:
        P(f"Error: {e}")

def do_encode_rot13() -> None:
    text = ask("Text          : ")
    P(f"\nROT13         : {rot13(text)}")

def do_decode_rot13() -> None:
    text = ask("Text          : ")
    P(f"\nROT13         : {rot13(text)}")   # symmetric

def do_encode_b64() -> None:
    text = ask("Plaintext     : ")
    P(f"\nBase64        : {to_base64(to_bytes(text))}")

def do_decode_b64() -> None:
    text = ask("Base64        : ")
    try:
        raw = from_base64(text)
        P(f"\nDecoded       : {safe_display(raw)}")
        P(f"Hex           : {raw.hex()}")
    except Exception as e:
        P(f"Error: {e}")

def do_encode_bin() -> None:
    text = ask("Plaintext     : ")
    P(f"\nBinary        : {to_binary(to_bytes(text))}")

def do_decode_bin() -> None:
    text = ask("Binary        : ")
    try:
        raw = from_binary(text)
        P(f"\nDecoded       : {safe_display(raw)}")
        P(f"Hex           : {raw.hex()}")
    except Exception as e:
        P(f"Error: {e}")

def do_hash() -> None:
    text = ask("Data          : ")
    P("Algorithms:")
    for k, (name, _) in HASH_ALGOS.items():
        P(f"  {k}) {name}")
    choice = ask("Choice [3]    : ") or "3"
    if choice not in HASH_ALGOS:
        P("Invalid algorithm")
        return
    name, _ = HASH_ALGOS[choice]
    digest = hash_data(to_bytes(text), choice)
    P(f"\n{name}        : {digest}")

def do_special() -> None:
    P("Paste the multi-encoded blob (Base64 / Binary / ROT13 layers).")
    blob = ask_multiline("Data")
    if not blob.strip():
        P("Empty input")
        return
    P("\n── Auto multi-layer decode ──")
    chain = multi_layer_decode(blob)
    for desc, val in chain:
        P(f"  [{desc}]")
        P(f"    {val[:500]}{'…' if len(val) > 500 else ''}")
    P("── End of chain ──")

def menu_encode() -> None:
    while True:
        P("\n  ┌─ ENCODE ──────────────────────┐")
        P("  │  1) XOR                        │")
        P("  │  2) ROT13                      │")
        P("  │  3) Base64                     │")
        P("  │  4) Binary                     │")
        P("  │  5) Hash                       │")
        P("  │  0) Back                       │")
        P("  └────────────────────────────────┘")
        c = ask("Select> ")
        if c == "1": do_encode_xor()
        elif c == "2": do_encode_rot13()
        elif c == "3": do_encode_b64()
        elif c == "4": do_encode_bin()
        elif c == "5": do_hash()
        elif c == "0": return
        else: P("Invalid option")

def menu_decode() -> None:
    while True:
        P("\n  ┌─ DECODE ──────────────────────┐")
        P("  │  1) XOR                        │")
        P("  │  2) ROT13                      │")
        P("  │  3) Base64                     │")
        P("  │  4) Binary                     │")
        P("  │  5) Hash (identify only)       │")
        P("  │  0) Back                       │")
        P("  └────────────────────────────────┘")
        c = ask("Select> ")
        if c == "1": do_decode_xor()
        elif c == "2": do_decode_rot13()
        elif c == "3": do_decode_b64()
        elif c == "4": do_decode_bin()
        elif c == "5":
            P("Hashes are one-way. Use option 5 in Encode to generate.")
            h = ask("Paste hash   : ")
            length = len(re.sub(r"[^0-9a-fA-F]", "", h))
            guess = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}.get(length, "unknown")
            P(f"Length {length} hex chars → likely {guess}")
        elif c == "0": return
        else: P("Invalid option")

def main_menu() -> None:
    while True:
        P(BANNER)
        P("  ┌─ MAIN MENU ───────────────────┐")
        P("  │  1) Encode                     │")
        P("  │  2) Decode                     │")
        P("  │  3) Special (multi-layer)      │")
        P("  │  0) Exit                       │")
        P("  └────────────────────────────────┘")
        c = ask("Select> ")
        if c == "1":
            menu_encode()
        elif c == "2":
            menu_decode()
        elif c == "3":
            do_special()
        elif c == "0":
            P("Bye.")
            break
        else:
            P("Invalid option")

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        P("\nInterrupted. Exiting.")
        sys.exit(0)
