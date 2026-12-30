#!/usr/bin/env python3
# Reassemble AssetBridge direct, chunked, and AES-256-GCM encrypted packs.
import argparse
import base64
import hashlib
import json
import shutil
from pathlib import Path


def safe_join(base_dir: Path, rel_path: str) -> Path:
    clean = rel_path.replace("\\", "/").lstrip("/")
    target = (base_dir / clean).resolve()
    base_resolved = base_dir.resolve()
    if target != base_resolved and base_resolved not in target.parents:
        raise ValueError(f"Unsafe path traversal blocked: {rel_path}")
    return target


def derive_aes_key(data: dict, password: str):
    if not password:
        raise RuntimeError("This pack is encrypted. Pass --password YOUR_PASSPHRASE to decrypt.")
    try:
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.primitives import hashes
    except ImportError as exc:
        raise RuntimeError(
            "Encrypted packs require the 'cryptography' package: pip install cryptography"
        ) from exc
    salt = base64.b64decode(data["kdfSaltBase64"])
    iters = int(data.get("kdfIterations") or 100000)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters)
    return kdf.derive(password.encode("utf-8"))


def decode_chunk(b64_text: str, aes_key=None) -> bytes:
    raw = base64.b64decode(b64_text)
    if aes_key is None:
        return raw
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(raw) <= 28:
        raise RuntimeError("Encrypted chunk is corrupted or truncated.")
    iv, ct = raw[:12], raw[12:]
    return AESGCM(aes_key).decrypt(iv, ct, None)


def reassemble_bundle_stream(data: dict, pack_dir: Path, target_base: Path, only: str = None, aes_key=None) -> int:
    bundle_chunks = data.get("bundleChunkPaths", [])
    chunk_idx = 0
    buf = b""
    buf_pos = 0

    def fill_next() -> bool:
        nonlocal chunk_idx, buf, buf_pos
        while chunk_idx < len(bundle_chunks):
            chunk_file = safe_join(pack_dir, bundle_chunks[chunk_idx])
            chunk_idx += 1
            b64_text = chunk_file.read_text(encoding="utf-8").strip()
            if b64_text:
                buf = decode_chunk(b64_text, aes_key)
                buf_pos = 0
                return True
        return False

    restored = 0
    entries = sorted(data.get("files", []), key=lambda e: e.get("bundleOffset", 0))
    for entry in entries:
        orig_path = entry["originalPath"]
        want_file = (only is None) or (orig_path == only) or (only in orig_path)
        remaining = int(entry["byteSize"])
        if want_file:
            out_file = safe_join(target_base, orig_path)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            hasher = hashlib.sha256()
            with out_file.open("wb") as fh:
                while remaining > 0:
                    if buf_pos >= len(buf) and not fill_next():
                        raise RuntimeError(f"Unexpected end of bundle stream at {orig_path}")
                    take = min(len(buf) - buf_pos, remaining)
                    piece = buf[buf_pos:buf_pos + take]
                    fh.write(piece)
                    hasher.update(piece)
                    buf_pos += take
                    remaining -= take
            expected_sha = entry.get("sha256", "")
            actual_sha = hasher.hexdigest()
            if expected_sha and actual_sha != expected_sha:
                raise RuntimeError(f"SHA-256 mismatch for {orig_path}: expected {expected_sha}, got {actual_sha}")
            restored += 1
        else:
            while remaining > 0:
                if buf_pos >= len(buf) and not fill_next():
                    raise RuntimeError(f"Unexpected end of bundle stream at {orig_path}")
                skip = min(len(buf) - buf_pos, remaining)
                buf_pos += skip
                remaining -= skip
    return restored


def reassemble_manifest(manifest_path: Path, out_root: Path, pack_subdir: bool, only: str = None, password: str = None) -> int:
    pack_dir = manifest_path.parent
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    pack_name = data.get("packName", pack_dir.name)
    target_base = (out_root / pack_name) if pack_subdir else out_root
    target_base.mkdir(parents=True, exist_ok=True)

    aes_key = derive_aes_key(data, password) if data.get("encrypted") else None

    if data.get("packagingMode") == "bundle-stream":
        restored = reassemble_bundle_stream(data, pack_dir, target_base, only=only, aes_key=aes_key)
        print(f"[AssetBridge] Restored {restored} files for pack '{pack_name}' -> {target_base}")
        return restored

    restored = 0
    for entry in data.get("files", []):
        orig_path = entry["originalPath"]
        if only is not None and orig_path != only and only not in orig_path:
            continue
        out_file = safe_join(target_base, orig_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)

        if entry.get("storageMode") == "direct" and entry.get("directRepoPath"):
            src_file = safe_join(pack_dir, entry["directRepoPath"])
            shutil.copy2(src_file, out_file)
            expected_sha = entry.get("sha256", "")
            if expected_sha:
                hasher = hashlib.sha256()
                with out_file.open("rb") as fh:
                    for block in iter(lambda: fh.read(65536), b""):
                        hasher.update(block)
                if hasher.hexdigest() != expected_sha:
                    raise RuntimeError(f"SHA-256 mismatch for {orig_path}")
            restored += 1
            continue

        if aes_key is not None:
            hasher = hashlib.sha256()
            with out_file.open("wb") as fh:
                for chunk_rel in entry["chunkPaths"]:
                    chunk_file = safe_join(pack_dir, chunk_rel)
                    text = chunk_file.read_text(encoding="utf-8").strip()
                    if text:
                        piece = decode_chunk(text, aes_key)
                        fh.write(piece)
                        hasher.update(piece)
            expected_sha = entry.get("sha256", "")
            if expected_sha and hasher.hexdigest() != expected_sha:
                raise RuntimeError(f"SHA-256 mismatch for {orig_path}")
            restored += 1
            continue

        chunks_b64 = []
        for chunk_rel in entry["chunkPaths"]:
            chunk_file = safe_join(pack_dir, chunk_rel)
            chunks_b64.append(chunk_file.read_text(encoding="utf-8").strip())

        raw = base64.b64decode("".join(chunks_b64)) if any(chunks_b64) else b""
        expected_sha = entry.get("sha256", "")
        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_sha and actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 mismatch for {orig_path}: expected {expected_sha}, got {actual_sha}"
            )
        out_file.write_bytes(raw)
        restored += 1

    print(f"[AssetBridge] Restored {restored} files for pack '{pack_name}' -> {target_base}")
    return restored


def main() -> None:
    parser = argparse.ArgumentParser(description="Reassemble AssetBridge game asset packs.")
    parser.add_argument("--root", default=".", help="Root folder containing asset packs")
    parser.add_argument("--pack", default=None, help="Single pack folder containing manifest.json")
    parser.add_argument("--only", default=None, help="Only restore files matching this original path")
    parser.add_argument("--password", default=None, help="Passphrase for AES-256-GCM encrypted packs")
    parser.add_argument("--out", default="./reconstructed_assets", help="Destination folder")
    args = parser.parse_args()

    out_root = Path(args.out)
    if args.pack:
        manifest = Path(args.pack) / "manifest.json"
        reassemble_manifest(manifest, out_root, pack_subdir=False, only=args.only, password=args.password)
        return

    root_dir = Path(args.root)
    manifests = sorted(root_dir.glob("*/manifest.json"))
    if not manifests:
        print(f"No pack manifest.json files found under {root_dir.resolve()}")
        return
    total = 0
    for manifest in manifests:
        total += reassemble_manifest(manifest, out_root, pack_subdir=True, only=args.only, password=args.password)
    print(f"[AssetBridge] Done! Total files restored: {total}")


if __name__ == "__main__":
    main()