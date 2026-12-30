# Game Asset Bridge Vault (`assets/`)

This directory contains game development assets uploaded directly (≤ 100 MB raw files) or in chunked Base64 `.txt` files (> 100 MB or optional encrypted chunking) with SHA-256 verification metadata.

## For AI Coding Agents & Developers
1. Inspect `ASSET_CATALOG.json` to discover all available asset packs and sample file paths.
2. Read any pack's `manifest.json` or `README_AI.md` for the full original directory tree.
3. Run `reassemble.py` to restore any pack into its exact original folders (pass `--password` for encrypted packs):
```bash
python3 assets/reassemble.py --root assets --out ./game_assets
```

## Synced Asset Packs (3)
- **cda13b7456893969e1f08bde71f4c6e0** — 1 files (86.41 MB), 1 direct • [model_3d] • [`manifest.json`](cda13b7456893969e1f08bde71f4c6e0/manifest.json)
- **22bcf62060359910d80ead7d059bfcd4** — 1 files (86.33 MB), 1 direct • [model_3d] • [`manifest.json`](22bcf62060359910d80ead7d059bfcd4/manifest.json)
- **24952615f449c3f05908fc639ada4192** — 1 files (87.22 MB), 1 direct • [model_3d] • [`manifest.json`](24952615f449c3f05908fc639ada4192/manifest.json)
