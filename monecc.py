#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
monECC - TP MonECC (ECC maison + AES-CBC)
Courbe: y^2 = x^3 + 35x + 3 (mod 101)
Point de base: P = (2, 9)

Commandes:
  - keygen  : génère une paire de clés (priv/pub) au format demandé
  - crypt   : chiffre un texte pour une clé publique (.pub)
  - decrypt : déchiffre un cryptogramme pour une clé privée (.priv)

Chiffrement (ECIES-like minimal, nécessaire pour pouvoir déchiffrer):
  - Tirer r
  - R = rP (transmis)
  - S = rQb (secret partagé)
  - KDF SHA-256("Sx;Sy") => iv=16 premiers, key=16 derniers (AES-128)
  - AES-CBC + PKCS7
  - Cryptogramme: base64("Rx;Ry"):base64(ciphertext)

Options (facultatif selon TP):
  - keygen: -f <prefix> -s <size>
  - crypt/decrypt: -i <inputfile> -o <outputfile>
"""

import argparse
import base64
import hashlib
import secrets
from dataclasses import dataclass
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend


# ---- Paramètres de la courbe : y^2 = x^3 + ax + b (mod p)
P_MOD = 101
A = 35
B = 3

# Point de base demandé
Gx, Gy = 2, 9


# -------------------------
# Utilitaires fichiers / IO
# -------------------------
def decode_text_file_bytes(data: bytes) -> str:
    """
    Décode un fichier texte en gérant les cas fréquents Windows:
    - UTF-8 avec BOM
    - UTF-16 LE/BE avec BOM
    - UTF-8 sans BOM
    - fallback latin-1 (évite crash, mais à utiliser en dernier recours)
    """
    # BOM UTF-8
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig")

    # BOM UTF-16 LE / BE
    if data.startswith(b"\xff\xfe"):
        return data.decode("utf-16-le")
    if data.startswith(b"\xfe\xff"):
        return data.decode("utf-16-be")

    # Tentative UTF-8 classique
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        # Dernier recours: latin-1 (ne plante jamais)
        return data.decode("latin-1")


def read_text_from_arg_or_file(text_arg: str, input_file: Optional[str]) -> str:
    """
    - Si -i est fourni, lit le contenu du fichier comme texte (encodage auto)
    - Sinon utilise text_arg
    """
    if input_file:
        with open(input_file, "rb") as f:
            raw = f.read()
        return decode_text_file_bytes(raw)
    return text_arg


def write_output(text: str, output_file: Optional[str]) -> None:
    """
    - Si -o est fourni, écrit dans output_file en UTF-8
    - Sinon affiche
    """
    if output_file:
        with open(output_file, "w", encoding="utf-8", newline="") as f:
            f.write(text)
    else:
        print(text)


def normalize_header(line: str) -> str:
    """
    L'énoncé peut parfois mettre des espaces:
      '---begin monECC public key ---'
    vs:
      '---begin monECC public key---'
    On normalise pour accepter les deux.
    """
    s = line.strip()
    s = s.replace(" key ---", " key---")
    s = s.replace(" private key ---", " private key---")
    s = s.replace(" public key ---", " public key---")
    while "  " in s:
        s = s.replace("  ", " ")
    return s


# ---- Outils modulo
def mod_inv(x: int, p: int) -> int:
    """Inverse modulaire: retourne x^{-1} mod p, p premier ici."""
    x %= p
    if x == 0:
        raise ZeroDivisionError("Inverse modulaire de 0 impossible")
    return pow(x, -1, p)


@dataclass(frozen=True)
class Point:
    x: int
    y: int


INF = None  # Point à l'infini représenté par None


def is_on_curve(Pt: Optional[Point]) -> bool:
    if Pt is INF:
        return True
    x, y = Pt.x % P_MOD, Pt.y % P_MOD
    return (y * y - (x * x * x + A * x + B)) % P_MOD == 0


def point_neg(Pt: Optional[Point]) -> Optional[Point]:
    if Pt is INF:
        return INF
    return Point(Pt.x % P_MOD, (-Pt.y) % P_MOD)


def point_add(P1: Optional[Point], P2: Optional[Point]) -> Optional[Point]:
    """Addition de points elliptique sur F_p."""
    if P1 is INF:
        return P2
    if P2 is INF:
        return P1

    x1, y1 = P1.x % P_MOD, P1.y % P_MOD
    x2, y2 = P2.x % P_MOD, P2.y % P_MOD

    # P + (-P) = INF
    if x1 == x2 and (y1 + y2) % P_MOD == 0:
        return INF

    if x1 == x2 and y1 == y2:
        # Doublement
        num = (3 * x1 * x1 + A) % P_MOD
        den = (2 * y1) % P_MOD
        lam = (num * mod_inv(den, P_MOD)) % P_MOD
    else:
        # Addition générale
        num = (y2 - y1) % P_MOD
        den = (x2 - x1) % P_MOD
        lam = (num * mod_inv(den, P_MOD)) % P_MOD

    x3 = (lam * lam - x1 - x2) % P_MOD
    y3 = (lam * (x1 - x3) - y1) % P_MOD
    return Point(x3, y3)


def scalar_mult(k: int, Pt: Optional[Point]) -> Optional[Point]:
    """Multiplication scalaire: double-and-add."""
    if k == 0 or Pt is INF:
        return INF
    if k < 0:
        return scalar_mult(-k, point_neg(Pt))

    result = INF
    addend = Pt

    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1

    return result


# ---- Key derivation / AES-CBC
def derive_aes_key_iv(shared: Point) -> Tuple[bytes, bytes]:
    """
    Dérive (iv, key) à partir de S=(x,y).
    Hash SHA-256 sur la chaîne "Sx;Sy".
    """
    data = f"{shared.x};{shared.y}".encode("utf-8")
    digest = hashlib.sha256(data).digest()  # 32 bytes
    iv = digest[:16]
    key = digest[16:]  # 16 bytes AES-128
    return iv, key


def aes_cbc_encrypt(plaintext: str, iv: bytes, key: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    return enc.update(padded) + enc.finalize()


def aes_cbc_decrypt(ciphertext: bytes, iv: bytes, key: bytes) -> str:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    padded = dec.update(ciphertext) + dec.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded) + unpadder.finalize()
    return data.decode("utf-8")


# ---- Format clés du TP
PRIV_HDR = "---begin monECC private key---"
PUB_HDR = "---begin monECC public key---"
END_FTR = "---end monECC key---"


def write_private_key(path: str, k: int) -> None:
    b64 = base64.b64encode(str(k).encode("utf-8")).decode("ascii")
    with open(path, "w", encoding="utf-8") as f:
        f.write(PRIV_HDR + "\n")
        f.write(b64 + "\n")
        f.write(END_FTR + "\n")


def write_public_key(path: str, Q: Point) -> None:
    payload = f"{Q.x};{Q.y}".encode("utf-8")
    b64 = base64.b64encode(payload).decode("ascii")
    with open(path, "w", encoding="utf-8") as f:
        f.write(PUB_HDR + "\n")
        f.write(b64 + "\n")
        f.write(END_FTR + "\n")


def read_private_key(path: str) -> int:
    with open(path, "r", encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f.readlines()]

    if len(lines) < 2:
        raise ValueError("Fichier de clé privée invalide (trop court)")

    if normalize_header(lines[0]) != PRIV_HDR:
        raise ValueError("Fichier de clé privée invalide: header attendu '---begin monECC private key---'")

    return int(base64.b64decode(lines[1]).decode("utf-8"))


def read_public_key(path: str) -> Point:
    with open(path, "r", encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f.readlines()]

    if len(lines) < 2:
        raise ValueError("Fichier de clé publique invalide (trop court)")

    if normalize_header(lines[0]) != PUB_HDR:
        raise ValueError("Fichier de clé publique invalide: header attendu '---begin monECC public key---'")

    raw = base64.b64decode(lines[1]).decode("utf-8")
    qx_s, qy_s = raw.split(";")
    Q = Point(int(qx_s), int(qy_s))

    if not is_on_curve(Q):
        raise ValueError("Clé publique: point Q non sur la courbe")
    return Q


# ---- Cryptogramme : base64(Rx;Ry) : base64(ciphertext)
def encode_cipher(R: Point, ciphertext: bytes) -> str:
    left = base64.b64encode(f"{R.x};{R.y}".encode("utf-8")).decode("ascii")
    right = base64.b64encode(ciphertext).decode("ascii")
    return f"{left}:{right}"


def decode_cipher(blob: str) -> Tuple[Point, bytes]:
    try:
        left, right = blob.split(":", 1)
        rraw = base64.b64decode(left).decode("utf-8")
        rx_s, ry_s = rraw.split(";")
        R = Point(int(rx_s), int(ry_s))
        if not is_on_curve(R):
            raise ValueError("Point R non sur la courbe")
        ct = base64.b64decode(right)
        return R, ct
    except Exception as e:
        raise ValueError("Cryptogramme invalide (format attendu base64(R):base64(ct))") from e


# ---- Commandes
def cmd_keygen(out_prefix: str, size: int) -> None:
    if size < 2:
        raise ValueError("size doit être >= 2")

    k = secrets.randbelow(size - 1) + 1  # [1, size-1]
    G = Point(Gx, Gy)
    if not is_on_curve(G):
        raise RuntimeError("Le point de base G n'est pas sur la courbe")

    Q = scalar_mult(k, G)
    if Q is INF:
        raise RuntimeError("Q = kG est INF, relancez keygen")

    write_private_key(out_prefix + ".priv", k)
    write_public_key(out_prefix + ".pub", Q)
    print(f"OK. Clés générées : {out_prefix}.priv / {out_prefix}.pub")


def cmd_crypt(pub_key_file: str, text_arg: str, input_file: Optional[str], output_file: Optional[str]) -> None:
    Qb = read_public_key(pub_key_file)
    plaintext = read_text_from_arg_or_file(text_arg, input_file)

    r = secrets.randbelow(1000 - 1) + 1
    G = Point(Gx, Gy)

    R = scalar_mult(r, G)
    if R is INF:
        raise RuntimeError("R = rP est INF, relancez crypt")

    S = scalar_mult(r, Qb)
    if S is INF:
        raise RuntimeError("S = rQb est INF, relancez crypt")

    iv, key = derive_aes_key_iv(S)
    ct = aes_cbc_encrypt(plaintext, iv, key)

    blob = encode_cipher(R, ct)
    write_output(blob, output_file)


def cmd_decrypt(priv_key_file: str, text_arg: str, input_file: Optional[str], output_file: Optional[str]) -> None:
    k = read_private_key(priv_key_file)
    blob = read_text_from_arg_or_file(text_arg, input_file).strip()

    R, ct = decode_cipher(blob)
    S = scalar_mult(k, R)
    if S is INF:
        raise RuntimeError("S = kR est INF, impossible de déchiffrer")

    iv, key = derive_aes_key_iv(S)
    pt = aes_cbc_decrypt(ct, iv, key)

    write_output(pt, output_file)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="monECC",
        description="monECC - TP ECC (keygen/crypt/decrypt)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="Génère une paire de clés")
    p_keygen.add_argument("-f", "--file", default="monECC", help="Préfixe des fichiers générés (défaut: monECC)")
    p_keygen.add_argument("-s", "--size", type=int, default=1000, help="Plage d'aléa (1..size), défaut 1000")

    p_crypt = sub.add_parser("crypt", help="Chiffre un texte pour une clé publique")
    p_crypt.add_argument("key", help="Fichier de clé publique .pub")
    p_crypt.add_argument("text", nargs="?", default="", help="Texte en clair (ignoré si -i est fourni)")
    p_crypt.add_argument("-i", "--input", help="Fichier texte d'entrée (à la place de <text>)")
    p_crypt.add_argument("-o", "--output", help="Fichier de sortie (sinon affiche)")

    p_decrypt = sub.add_parser("decrypt", help="Déchiffre un cryptogramme pour une clé privée")
    p_decrypt.add_argument("key", help="Fichier de clé privée .priv")
    p_decrypt.add_argument("text", nargs="?", default="", help="Cryptogramme (ignoré si -i est fourni)")
    p_decrypt.add_argument("-i", "--input", help="Fichier texte d'entrée (à la place de <text>)")
    p_decrypt.add_argument("-o", "--output", help="Fichier de sortie (sinon affiche)")

    return parser


def main():
    args = build_parser().parse_args()

    if args.command == "keygen":
        cmd_keygen(args.file, args.size)
    elif args.command == "crypt":
        cmd_crypt(args.key, args.text, args.input, args.output)
    elif args.command == "decrypt":
        cmd_decrypt(args.key, args.text, args.input, args.output)


if __name__ == "__main__":
    main()
