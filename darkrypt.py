import argparse
import base64
import hashlib
import hmac
import math
import mimetypes
import os
import sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from PIL import Image, PngImagePlugin

from encryption import Mode, defaults, encryption

METADATA_KEY = "drk"
DEFAULT_PASSWORD = "DarKrypt"
DEFAULT_ENCRYPT_OUTPUT = "drk_enc.png"
DEFAULT_DECRYPT_OUTPUT = "drk_dec"
SALT_BYTES = 16
AUTH_KEY_BYTES = 32

# OWASP-recommended baseline parameters for Argon2id
ARGON2_ITERATIONS = 3
ARGON2_LANES = 4
ARGON2_MEMORY_COST = 64 * 1024

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"%PDF-", ".pdf"),
    (b"PK\x03\x04", ".zip"),
    (b"\x1f\x8b\x08", ".gz"),
    (b"Rar!\x1a\x07", ".rar"),
    (b"7z\xbc\xaf\x27\x1c", ".7z"),
    (b"ID3", ".mp3"),
    (b"OggS", ".ogg"),
    (b"fLaC", ".flac"),
    (b"\x00\x00\x00\x18ftyp", ".mp4"),
    (b"\x00\x00\x00\x20ftyp", ".mp4"),
    (b"\x1a\x45\xdf\xa3", ".mkv"),
    (b"SQLite format 3\x00", ".sqlite"),
    (b"MZ", ".exe"),
    (b"\x7fELF", ".elf"),
]

def detect_file_extension(input_path: Path, data: bytes):
    ext = input_path.suffix.lower()
    if ext:
        return ext

    for sig, detected_ext in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return detected_ext

    if data.startswith(b"RIFF") and len(data) >= 12:
        riff_type = data[8:12]
        if riff_type == b"WAVE":
            return ".wav"
        if riff_type == b"AVI ":
            return ".avi"
        if riff_type == b"WEBP":
            return ".webp"

    guessed_mime, _ = mimetypes.guess_type(input_path.name)
    if guessed_mime:
        guessed_ext = mimetypes.guess_extension(guessed_mime)
        if guessed_ext:
            return guessed_ext.lower()

    try:
        data[:4096].decode("utf-8")
        if data:
            return ".txt"
    except UnicodeDecodeError:
        pass

    return ""

def encode_ext(ext: str):
    return base64.urlsafe_b64encode(ext.encode("utf-8")).decode("ascii")

def decode_ext(encoded_ext: str):
    try:
        return base64.urlsafe_b64decode(encoded_ext.encode("ascii")).decode("utf-8")
    except Exception as exc:
        raise ValueError(f"Malformed encoded file extension in metadata: {encoded_ext!r}") from exc

def resolve_encrypt_output(output_png: str | Path | None):
    if output_png is None or str(output_png).strip() == "":
        return Path(DEFAULT_ENCRYPT_OUTPUT)
    out = Path(output_png)
    if out.suffix.lower() != ".png":
        out = Path(f"{out}.png")
    return out

def resolve_decrypt_output(output_file: str | Path | None, original_ext: str):
    base = (Path(DEFAULT_DECRYPT_OUTPUT) if output_file is None or str(output_file).strip() == "" else Path(output_file))
    if original_ext:
        normalized_ext = original_ext if original_ext.startswith(".") else f".{original_ext}"
        return base.with_suffix(normalized_ext)
    return base.with_suffix("") if base.suffix else base

def resolve_password(password: str | None):
    if password is None:
        return DEFAULT_PASSWORD
    if not password:
        raise ValueError("Password cannot be empty")
    return password

def derive_materials_from_password(password: str, salt: bytes, key_bits: int, iv_bits: int, needs_iv: bool):
    effective_password = resolve_password(password)
    key_len = key_bits // 8
    iv_len = (iv_bits // 8) if needs_iv else 0
    total_len = key_len + iv_len + AUTH_KEY_BYTES
    kdf = Argon2id(salt=salt, length=total_len, iterations=ARGON2_ITERATIONS, lanes=ARGON2_LANES, memory_cost=ARGON2_MEMORY_COST)
    material = kdf.derive(effective_password.encode("utf-8"))
    key = material[:key_len]
    iv = material[key_len : key_len + iv_len] if needs_iv else b""
    auth_key = material[key_len + iv_len :]
    return key, iv, auth_key

def compute_mac(auth_key: bytes, header_without_tag: str, encrypted_bytes: bytes):
    mac = hmac.new(auth_key, digestmod=hashlib.sha256)
    mac.update(header_without_tag.encode("utf-8"))
    mac.update(b"|")
    mac.update(encrypted_bytes)
    return mac.hexdigest()

def pad_bytes(data: bytes, block_size: int):
    bs = max(1, block_size // 8)
    pad_len = bs - (len(data) % bs)
    return data + (b"\x00" * pad_len)

def build_cipher_mode(method: dict, iv: bytes):
    mode_enum = method["mode"]
    if mode_enum == Mode.NONE:
        return None
    if mode_enum == Mode.ECB:
        return modes.ECB()
    if mode_enum == Mode.CBC:
        return modes.CBC(iv)
    if mode_enum == Mode.CTR:
        return modes.CTR(iv)
    if mode_enum == Mode.OFB:
        return modes.OFB(iv)
    if mode_enum == Mode.CFB:
        return modes.CFB(iv)

    raise ValueError(f"Unsupported cipher mode: {mode_enum}")

def encrypt_file(input_path: str | Path, output_png: str | Path | None = None, password: str | None = None, algo: str = defaults.ALGORITHM):
    if algo not in encryption.methods:
        raise ValueError(f"Unsupported algorithm: {algo!r}")

    effective_password = resolve_password(password)
    method = encryption.methods[algo]
    in_path = Path(input_path)
    plaintext = in_path.read_bytes()
    file_ext = detect_file_extension(in_path, plaintext)
    encoded_ext = encode_ext(file_ext)
    needs_iv = method["mode"] not in (Mode.NONE, Mode.ECB)
    salt = os.urandom(SALT_BYTES)
    key, iv, auth_key = derive_materials_from_password(password=effective_password, salt=salt, key_bits=method["key_size"], iv_bits=method["block_size"], needs_iv=needs_iv)
    cipher_mode = build_cipher_mode(method, iv)
    data_to_encrypt = (pad_bytes(plaintext, method["block_size"]) if method["mode"] in (Mode.ECB, Mode.CBC) else plaintext)
    cipher = Cipher(method["algorithm"](key), cipher_mode)
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(data_to_encrypt) + encryptor.finalize()
    header_without_tag = (f"pwd,{algo},{salt.hex()},{encoded_ext},{len(plaintext)},{len(encrypted)}")
    tag_hex = compute_mac(auth_key, header_without_tag, encrypted)

    pixel_count = math.ceil(len(encrypted) / 3)
    size = max(1, math.ceil(math.sqrt(pixel_count)))
    total_pixel_bytes = size * size * 3
    padded_pixels = encrypted + (b"\x00" * (total_pixel_bytes - len(encrypted)))

    img = Image.frombytes("RGB", (size, size), padded_pixels)

    meta = PngImagePlugin.PngInfo()
    meta.add_text(METADATA_KEY, f"{header_without_tag},{tag_hex}")

    out_path = resolve_encrypt_output(output_png)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG", pnginfo=meta)
    print(f"Encrypted image created: {out_path}")

def decrypt_file(encrypted_png: str | Path, output_file: str | Path | None = None, password: str | None = None):
    effective_password = resolve_password(password)
    img = Image.open(encrypted_png)
    meta = img.info.get(METADATA_KEY)
    if not meta:
        raise ValueError(f"Not a valid DarKrypt image (missing '{METADATA_KEY}' metadata)")

    parts = meta.split(",")
    if len(parts) != 7:
        raise ValueError(f"Malformed {METADATA_KEY} metadata: {meta!r}")

    auth_mode, algo, salt_hex, encoded_ext, orig_len_str, enc_len_str, tag_hex = parts
    if auth_mode != "pwd":
        raise ValueError(f"Unsupported auth mode in metadata: {auth_mode!r}")

    original_ext = decode_ext(encoded_ext)
    orig_len = int(orig_len_str)
    enc_len = int(enc_len_str)

    if algo not in encryption.methods:
        raise ValueError(f"Unsupported algorithm in metadata: {algo!r}")

    method = encryption.methods[algo]
    needs_iv = method["mode"] not in (Mode.NONE, Mode.ECB)
    salt = bytes.fromhex(salt_hex)
    key, iv, auth_key = derive_materials_from_password(password=effective_password, salt=salt, key_bits=method["key_size"], iv_bits=method["block_size"], needs_iv=needs_iv)

    raw_pixels = img.tobytes()
    if enc_len > len(raw_pixels):
        raise ValueError("Encrypted byte length exceeds image pixel buffer size")

    encrypted_bytes = raw_pixels[:enc_len]
    header_without_tag = ",".join(parts[:6])
    expected_tag_hex = compute_mac(auth_key, header_without_tag, encrypted_bytes)
    if not hmac.compare_digest(expected_tag_hex, tag_hex):
        raise ValueError("Incorrect password or corrupted encrypted data")

    cipher_mode = build_cipher_mode(method, iv)
    cipher = Cipher(method["algorithm"](key), cipher_mode)
    decryptor = cipher.decryptor()
    decrypted = decryptor.update(encrypted_bytes) + decryptor.finalize()

    out_path = resolve_decrypt_output(output_file, original_ext)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(decrypted[:orig_len])
    print(f"File restored: {out_path}")


def build_parser():
    parser = argparse.ArgumentParser(prog="darkrypt", description="Encrypt files into RGB PNG images or decrypt DarKrypt PNG images back to files.")
    parser.add_argument("--list-algos", action="store_true", help="List all supported cipher algorithms and exit")
    subparsers = parser.add_subparsers(dest="command", required=False)

    enc_parser = subparsers.add_parser("encrypt", help="Encrypt a file into a PNG image")
    enc_parser.add_argument("-i", "--input", required=True, help="Path to the input file to encrypt")
    enc_parser.add_argument("-o", "--output", default=None, help=f"Path to the output PNG file (default: {DEFAULT_ENCRYPT_OUTPUT})")
    enc_parser.add_argument("-p", "--password", default=None, help="Optional password, falls back to a default password if omitted")
    enc_parser.add_argument("-a", "--algo", default=defaults.ALGORITHM, help=f"Cipher algorithm and mode (default: {defaults.ALGORITHM}; use --list-algos to view all)")

    dec_parser = subparsers.add_parser("decrypt", help="Decrypt a DarKrypt PNG image back to a file")
    dec_parser.add_argument("-i", "--input", required=True, help="Path to the encrypted PNG file")
    dec_parser.add_argument("-o", "--output", default=None, help=f"Path to the restored output file (default: {DEFAULT_DECRYPT_OUTPUT} with detected extension)")
    dec_parser.add_argument("-p", "--password", default=None, help="Optional password; falls back to the built-in default password if omitted")

    return parser

def main(argv: list[str] | None = None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_algos:
        for algo_name in sorted(encryption.methods.keys()):
            print(algo_name)
        return 0

    if not args.command:
        parser.print_help()
        return 1

    try:
        if args.command == "encrypt":
            if args.algo not in encryption.methods:
                raise ValueError(f"Unsupported algorithm: {args.algo!r} (run with --list-algos to see valid options)")
            encrypt_file(input_path=args.input, output_png=args.output, password=args.password, algo=args.algo)
        elif args.command == "decrypt":
            decrypt_file(encrypted_png=args.input, output_file=args.output, password=args.password)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0

if __name__ == "__main__":
    raise SystemExit(main())