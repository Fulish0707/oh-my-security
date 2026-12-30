#!/usr/bin/env python3
"""Download Foundation-Sec-8B-Instruct GGUF into ./models/ for air-gapped llama-server."""

import argparse
from pathlib import Path
import sys
import urllib.request

DEFAULT_REPO = "mradermacher/Foundation-Sec-8B-Instruct-i1-GGUF"
DEFAULT_FILENAME = "Foundation-Sec-8B-Instruct.i1-Q5_K_M.gguf"
CHUNK_SIZE = 1024 * 1024  # 1 MiB


def download_file(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[skip] File already exists: {dest} ({dest.stat().st_size / (1024**3):.2f} GiB)")
        return

    tmp_path = dest.with_suffix(dest.suffix + ".part")
    existing = tmp_path.stat().st_size if tmp_path.exists() else 0

    headers = {"User-Agent": "mini-soc-model-downloader/1.0"}
    if existing > 0:
        headers["Range"] = f"bytes={existing}-"
        print(f"[resume] Resuming from {existing / (1024**2):.1f} MiB")

    req = urllib.request.Request(url, headers=headers)
    print(f"[download] {url} -> {dest}")

    with urllib.request.urlopen(req) as resp:
        total_header = resp.headers.get("Content-Length")
        total = int(total_header) + existing if total_header else None
        mode = "ab" if existing > 0 and resp.status == 206 else "wb"
        downloaded = existing if mode == "ab" else 0

        with open(tmp_path, mode) as out:
            while True:
                chunk = resp.read(CHUNK_SIZE)
                if not chunk:
                    break
                out.write(chunk)
                downloaded += len(chunk)
                if total:
                    pct = (downloaded / total) * 100
                    sys.stdout.write(
                        f"\r  {downloaded / (1024**3):.2f} / {total / (1024**3):.2f} GiB ({pct:.1f}%)"
                    )
                else:
                    sys.stdout.write(f"\r  {downloaded / (1024**3):.2f} GiB downloaded")
                sys.stdout.flush()

    print()
    tmp_path.replace(dest)
    print(f"[done] Saved to {dest}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Download GGUF model for local llama-server.")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="Hugging Face repo ID")
    parser.add_argument("--filename", default=DEFAULT_FILENAME, help="GGUF filename in repo")
    parser.add_argument("--output-dir", default="models", help="Local directory to save model")
    args = parser.parse_args()

    url = f"https://huggingface.co/{args.repo}/resolve/main/{args.filename}"
    dest = Path(args.output_dir) / args.filename
    download_file(url, dest)


if __name__ == "__main__":
    main()
