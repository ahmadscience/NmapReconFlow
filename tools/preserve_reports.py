"""Make a private, offline copy of text reports after an interruption."""

import argparse
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile


def is_report(path):
    """Recognize both single-result and campaign layouts."""
    if path.parent.name in {"nmap", "recon", "exports", "by_service"} or (
        path.parent.name.isdigit() and path.parent.parent.name == "recon"
    ):
        return path.suffix in {".txt", ".nmap", ".gnmap", ".xml", ".csv", ".jsonl"}
    return (
        path.name in {".nmapReconFlow.state", "summary.md", "summary.json",
                      "summary.html", "campaign_summary.md"}
        or path.match("nmapReconFlow_*.txt")
        or path.suffix == ".log"
    )


def copy_text(directory, name, output):
    # Open relative to the walked directory. Never follow file links or wait on pipes.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as src:
        before = os.fstat(src.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("expected a regular file with only one hard link")
        digest = hashlib.sha256()
        remaining = before.st_size
        with output.open("xb") as dest:
            while remaining:
                chunk = src.read(min(remaining, 1024 * 1024))
                if not chunk:
                    break
                dest.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
        after = os.fstat(src.fileno())
        changed = remaining or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
        return before.st_size - remaining, digest.hexdigest(), bool(changed)


def preserve(source, parent):
    source, parent = source.resolve(strict=True), parent.resolve(strict=True)
    if not source.is_dir() or not parent.is_dir():
        raise ValueError("Choose an existing results folder and an existing destination folder.")
    if source == parent or source in parent.parents:
        raise ValueError("Choose a destination outside the results folder.")

    folder = Path(tempfile.mkdtemp(prefix="private-reports-", dir=parent))
    print("Private copy folder", ascii(str(folder)), flush=True)
    pending = folder / "INCOMPLETE.txt"
    copied = warnings = 0
    with pending.open("x", encoding="utf-8") as index:
        def warn(message):
            nonlocal warnings
            warnings += 1
            print("CHECK", message, file=index, flush=True)

        print("If this file is named INCOMPLETE.txt, check the warnings below.",
              "If the final file count is missing, the copy was interrupted.",
              "Saved text only. Original results may be incomplete or outdated.",
              "Treat all files as private, untrusted text. Do not execute them.",
              "File number | bytes copied | SHA-256 | original relative path",
              sep="\n", file=index, flush=True)
        for root, dirs, files, directory in os.fwalk(
            source, onerror=lambda error: warn(ascii(str(error))), follow_symlinks=False
        ):
            base = Path(root).relative_to(source)
            for subdir in sorted(dirs):
                if os.path.islink(Path(root) / subdir):
                    dirs.remove(subdir)
                    warn("Skipped linked folder " + ascii(str(base / subdir)))
            for name in sorted(files):
                relative = base / name
                if not is_report(relative):
                    continue
                label = ascii(str(relative))
                output = folder / f"{copied + 1:04}.txt"
                partial = output.with_suffix(".partial")
                try:
                    size, digest, changed = copy_text(directory, name, partial)
                    partial.rename(output)
                except (OSError, ValueError) as error:
                    warn(f"Could not copy {label} ({ascii(str(error))})")
                    if partial.exists():
                        partial.rename(folder / f"unfinished-{warnings}.partial")
                    continue
                copied += 1
                print(output.name, size, digest, label, sep=" | ", file=index, flush=True)
                if changed:
                    warn("File changed while being copied. Check " + label)
                elif size == 0:
                    warn("Empty file " + label)
        if not copied:
            warn("No reports copied. Check that you selected the results folder.")
        print(f"{copied} files copied. {warnings} warnings.", file=index)
    if not warnings:
        pending.rename(folder / "INDEX.txt")
    return copied, warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="Folder containing saved results")
    parser.add_argument("--destination", type=Path, default=Path.home(),
                        help="Existing parent folder for the private copy (default is your home folder)")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        copied, warnings = preserve(args.results, args.destination)
    except (OSError, ValueError, RuntimeError) as error:
        print("Copy stopped.", ascii(str(error)), file=sys.stderr)
        return 2
    print(f"{copied} files copied.")
    if warnings:
        print("Open INCOMPLETE.txt for warnings. Keep the original folder.")
        return 1
    print("Open INDEX.txt to find your files. The original results may still be partial.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
