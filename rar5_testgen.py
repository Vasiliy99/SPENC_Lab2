"""
rar5_testgen.py

Генератор учебных тестовых векторов RAR5 для офлайн-проверки пароля.

Что генерирует:
  - rar5_test_vectors.json       манифест с солью, lg2, pswcheck и hash-строкой
  - rar5_hashcat.txt             строки $rar5$... для hashcat -m 13000
  - training_passwords.txt       правильные пароли учебного набора
  - verification_candidates.txt  правильные + заведомо неверные кандидаты

Опционально:
  --real-rar                     создать настоящий RAR5-архив через rar/rar2john
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence

DEFAULT_PASSWORDS = [
    "hashcat",
    "123456",
    "password",
    "P@ssw0rd!",
    "Rar5-Strong-2026!",
    "correct horse battery staple",
]

WRONG_PASSWORDS = [
    "wrong",
    "1234567",
    "Password1",
    "letmein",
    "Rar5-Strong-2026",
]

OFFICIAL_VECTOR = {
    "id": "hashcat_official",
    "password": "hashcat",
    "lg2": 15,
    "salt_hex": "38466361001011015181344360681307",
    "iv_hex": "00000000000000000000000000000000",
    "pswcheck_hex": "cc7a30583e62676a",
}


def fold_pswcheck(dk: bytes) -> bytes:
    """XOR-fold 32-байтового вывода PBKDF2 в 8-байтовый pswcheck."""
    if len(dk) != 32:
        raise ValueError("dk must be 32 bytes")
    out = bytearray(8)
    for i, b in enumerate(dk):
        out[i % 8] ^= b
    return bytes(out)


def derive_pswcheck(password: str, salt: bytes, lg2: int) -> bytes:
    """
    RAR5 password check:
      iterations = 2^lg2 + 32
      dk = PBKDF2-HMAC-SHA256(password_utf8, salt, iterations, dklen=32)
      pswcheck = XOR-fold(dk, 8 bytes)
    """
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


def make_hash_line(
    salt: bytes,
    lg2: int,
    pswcheck: bytes,
    iv: Optional[bytes] = None,
) -> str:
    """
    Формат hashcat mode 13000:
      $rar5$16$<salt_hex>$<lg2>$<iv_hex>$8$<pswcheck_hex>
    IV в проверке пароля не участвует; для синтетики используем нули.
    """
    if len(salt) != 16:
        raise ValueError("salt must be 16 bytes")
    if len(pswcheck) != 8:
        raise ValueError("pswcheck must be 8 bytes")
    if iv is None:
        iv = b"\x00" * 16
    if len(iv) != 16:
        raise ValueError("iv must be 16 bytes")

    return f"$rar5$16${salt.hex()}${lg2}${iv.hex()}$8${pswcheck.hex()}"


def official_selftest() -> None:
    """Сверка реализации с официальным вектором hashcat."""
    salt = bytes.fromhex(OFFICIAL_VECTOR["salt_hex"])
    got = derive_pswcheck("hashcat", salt, 15)
    if got.hex() != OFFICIAL_VECTOR["pswcheck_hex"]:
        raise RuntimeError(
            "RAR5 self-test failed: "
            f"got={got.hex()}, expected={OFFICIAL_VECTOR['pswcheck_hex']}"
        )


def generate_vectors(
    passwords: Sequence[str],
    lg2: int,
) -> List[Dict[str, object]]:
    vectors: List[Dict[str, object]] = []

    for idx, password in enumerate(passwords):
        salt = secrets.token_bytes(16)
        pswcheck = derive_pswcheck(password, salt, lg2)

        vector: Dict[str, object] = {
            "id": f"v{idx:03d}",
            "password": password,
            "lg2": lg2,
            "salt_hex": salt.hex(),
            "iv_hex": "00" * 16,
            "pswcheck_hex": pswcheck.hex(),
            "hash": make_hash_line(salt, lg2, pswcheck),
        }
        vectors.append(vector)

    return vectors


def try_create_real_archive(
    password: str,
    out_dir: Path,
) -> Optional[Dict[str, str]]:
    """
    Опционально: создать настоящий RAR5-архив с -hp (шифрование заголовков)
    и извлечь $rar5$-строку через rar2john.

    Требует установленных rar и rar2john в PATH.
    """
    RAR_EXE = Path(r"C:\Program Files\WinRAR\Rar.exe") #Заменить на свой адрес 
    RAR2JOHN_EXE = Path(r"C:\Program Files\john\run\john-1.9.0-jumbo-1-win64\run\rar2john.exe")#Заменить на свой адрес

    rar = str(RAR_EXE) if RAR_EXE.is_file() else None
    rar2john = str(RAR2JOHN_EXE) if RAR2JOHN_EXE.is_file() else None

    if not rar or not rar2john:
        return {"error": "rar and/or rar2john not found in PATH"}

    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="rar5_real_") as td:
        td_path = Path(td)
        payload = td_path / "payload.txt"
        payload.write_text("RAR5 real-archive test payload\n", encoding="utf-8")

        archive = out_dir / "real_archive.rar"

        cmd = [
            rar,
            "a",
            "-ma5",
            "-m0",
            "-ep1",
            "-idq",
            f"-hp{password}",
            str(archive),
            str(payload),
        ]

        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0 or not archive.exists():
            return {"error": (proc.stderr or proc.stdout).strip()}

        proc2 = subprocess.run(
            [rar2john, str(archive)],
            capture_output=True,
            text=True,
        )
        if proc2.returncode != 0:
            return {"error": (proc2.stderr or proc2.stdout).strip()}

        for line in proc2.stdout.splitlines():
            if "$rar5$" in line:
                hash_line = "$rar5$" + line.split("$rar5$", 1)[1].strip()
                hash_path = out_dir / "real_archive_hash.txt"
                hash_path.write_text(hash_line + "\n", encoding="utf-8")
                return {
                    "archive": str(archive),
                    "hash_file": str(hash_path),
                    "hash": hash_line,
                }

    return {"error": "rar2john output did not contain a $rar5$ line"}


def write_outputs(
    out_dir: Path,
    vectors: List[Dict[str, object]],
    real_info: Optional[Dict[str, str]],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest: Dict[str, object] = {
        "technology": "RAR5 (WinRAR 5+)",
        "hashcat_mode": 13000,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations_formula": "2^lg2 + 32",
        "pswcheck": "XOR-fold(PBKDF2 output, 8 bytes)",
        "note": (
            "Учебные векторы уровня password-check. "
            "Они не содержат AES-шифртекста и не являются полными архивами."
        ),
        "official_selftest": OFFICIAL_VECTOR,
        "vectors": vectors,
    }

    if real_info is not None:
        manifest["real_archive"] = real_info

    (out_dir / "rar5_test_vectors.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    (out_dir / "rar5_hashcat.txt").write_text(
        "\n".join(str(v["hash"]) for v in vectors) + "\n",
        encoding="utf-8",
    )

    (out_dir / "training_passwords.txt").write_text(
        "\n".join(str(v["password"]) for v in vectors) + "\n",
        encoding="utf-8",
    )

    candidates: List[str] = []
    seen = set()

    for v in vectors:
        p = str(v["password"])
        if p not in seen:
            seen.add(p)
            candidates.append(p)

    for p in WRONG_PASSWORDS:
        if p not in seen:
            seen.add(p)
            candidates.append(p)

    (out_dir / "verification_candidates.txt").write_text(
        "\n".join(candidates) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Генератор учебных RAR5 password-check векторов."
    )
    parser.add_argument(
        "--passwords-file",
        type=Path,
        help="Файл со списком паролей (по одному в строке).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("rar5_test_data"),
        help="Каталог для результатов.",
    )
    parser.add_argument(
        "--lg2",
        type=int,
        default=15,
        help="Log2 числа итераций KDF; WinRAR default = 15.",
    )
    parser.add_argument(
        "--real-rar",
        action="store_true",
        help="Дополнительно создать настоящий RAR5-архив через rar/rar2john.",
    )

    args = parser.parse_args()

    official_selftest()
    print("[+] RAR5/hashcat official self-test: PASS")

    if args.passwords_file:
        passwords = [
            line.strip()
            for line in args.passwords_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    else:
        passwords = list(DEFAULT_PASSWORDS)

    if not passwords:
        raise SystemExit("Список паролей пуст.")

    vectors = generate_vectors(passwords, args.lg2)

    real_info: Optional[Dict[str, str]] = None
    if args.real_rar:
        real_info = try_create_real_archive(passwords[0], args.out_dir)
        if real_info and "error" in real_info:
            print(f"[!] Настоящий RAR5-архив не создан: {real_info['error']}")

    write_outputs(args.out_dir, vectors, real_info)

    print(f"[+] Создано векторов: {len(vectors)}")
    print(f"[+] Каталог: {args.out_dir.resolve()}")
    print("[+] Файлы:")
    print("    - rar5_test_vectors.json")
    print("    - rar5_hashcat.txt")
    print("    - training_passwords.txt")
    print("    - verification_candidates.txt")
    if real_info and "archive" in real_info:
        print(f"    - {real_info['archive']}")
        print(f"    - {real_info['hash_file']}")


if __name__ == "__main__":
    main()
