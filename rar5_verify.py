"""
rar5_verify.py

Проверяет набор паролей-кандидатов против сгенерированных RAR5-векторов.
Использует тот же алгоритм, что hashcat mode 13000:
  PBKDF2-HMAC-SHA256(..., 2^lg2 + 32, 32) -> XOR-fold -> pswcheck
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Dict, List

OFFICIAL_VECTOR = {
    "password": "hashcat",
    "lg2": 15,
    "salt_hex": "38466361001011015181344360681307",
    "pswcheck_hex": "cc7a30583e62676a",
}


def fold_pswcheck(dk: bytes) -> bytes:
    if len(dk) != 32:
        raise ValueError("dk must be 32 bytes")
    out = bytearray(8)
    for i, b in enumerate(dk):
        out[i % 8] ^= b
    return bytes(out)


def derive_pswcheck(password: str, salt: bytes, lg2: int) -> bytes:
    if len(salt) != 16:
        raise ValueError("RAR5 salt must be 16 bytes")
    if not 0 <= lg2 <= 24:
        raise ValueError("lg2 out of supported range")

    iterations = (1 << lg2) + 32
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )
    return fold_pswcheck(dk)


def official_selftest() -> None:
    salt = bytes.fromhex(OFFICIAL_VECTOR["salt_hex"])
    got = derive_pswcheck("hashcat", salt, 15)
    if got.hex() != OFFICIAL_VECTOR["pswcheck_hex"]:
        raise RuntimeError(
            "RAR5 self-test failed: "
            f"got={got.hex()}, expected={OFFICIAL_VECTOR['pswcheck_hex']}"
        )


def verify_password(password: str, vector: Dict[str, object]) -> bool:
    salt = bytes.fromhex(str(vector["salt_hex"]))
    expected = bytes.fromhex(str(vector["pswcheck_hex"]))
    got = derive_pswcheck(password, salt, int(vector["lg2"]))
    return hmac.compare_digest(got, expected)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Проверка паролей-кандидатов против RAR5-векторов."
    )
    parser.add_argument(
        "--vectors",
        type=Path,
        default=Path("rar5_test_data/rar5_test_vectors.json"),
        help="JSON-манифест, созданный rar5_testgen.py.",
    )
    parser.add_argument(
        "--candidates",
        type=Path,
        default=Path("rar5_test_data/verification_candidates.txt"),
        help="Файл кандидатов, по одному паролю в строке.",
    )

    args = parser.parse_args()

    official_selftest()
    print("[+] RAR5/hashcat official self-test: PASS")

    data = json.loads(args.vectors.read_text(encoding="utf-8"))
    vectors: List[Dict[str, object]] = data["vectors"]

    candidates = [
        line.strip()
        for line in args.candidates.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    matched = 0
    t0 = time.perf_counter()

    for vector in vectors:
        found = None
        for candidate in candidates:
            if verify_password(candidate, vector):
                found = candidate
                break

        if found is not None:
            matched += 1
            print(f"[+] {vector['id']}: MATCH  password={found!r}")
        else:
            print(f"[-] {vector['id']}: NO MATCH")

    elapsed = time.perf_counter() - t0
    print(f"[i] Итог: {matched}/{len(vectors)} векторов совпало за {elapsed:.2f} с")

    if matched != len(vectors):
        raise SystemExit(1)


if __name__ == "__main__":
    main()