"""Save, check or recover private text reports offline."""

import argparse
from contextlib import ExitStack
import errno
import hashlib
import os
import re
from pathlib import Path
import stat
import sys
import tempfile


def is_report(path):
    """Recognize both single-result and campaign layouts."""
    if path.parent.name in {"nmap", "recon", "exports", "by_service"} or (
        path.parent.name.isdigit() and path.parent.parent.name == "recon"
    ):
        if ".nmap.partial" in path.name or ".xml.partial" in path.name or ".gnmap.partial" in path.name:
            return True
        return path.suffix in {".txt", ".nmap", ".gnmap", ".xml", ".csv", ".jsonl"}
    return (
        path.name in {".nmapReconFlow.state", ".nmapReconFlow.events", "progress.md",
                      "summary.md", "summary.json", "summary.html", "campaign_summary.md"}
        or path.match("nmapReconFlow_*.txt")
        or path.suffix == ".log"
    )


def open_regular(directory, name):
    # Open relative to the walked directory. Never follow file links or wait on pipes.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    src = os.fdopen(os.open(name, flags, dir_fd=directory), "rb")
    info = os.fstat(src.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        src.close()
        raise ValueError("expected a regular file with only one hard link")
    return src


def copy_text(directory, name, output):
    with open_regular(directory, name) as src:
        before = os.fstat(src.fileno())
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


PHASES = {"Network", "Port", "Script", "Full", "Service", "UDP", "UDP_Service", "Vulns", "Recon"}
OUTCOMES = {
    "done": "recorded as finished",
    "error": "unfinished (error)",
    "timeout": "unfinished (time limit reached)",
    "skipped": "skipped",
    "running": "unfinished (no finish recorded)",
}


def explain_progress(path, changed):
    """Describe complete records from the private copy without trusting their content."""
    if changed:
        return "Progress unknown. The record changed during copying."
    latest = {}
    unreadable = False
    with path.open("rb") as stream:
        for raw in iter(lambda: stream.readline(128), b""):
            if not raw.endswith(b"\n"):
                unreadable = True
                # Discard the entire oversized or torn record, including its tail.
                while raw and not raw.endswith(b"\n"):
                    raw = stream.readline(128)
                continue
            if raw.lstrip().startswith(b"#"):
                continue
            phase, _, status = raw.rstrip(b"\r\n").decode("ascii", "replace").partition("=")
            if phase not in PHASES or status not in OUTCOMES:
                unreadable = True
                continue
            latest.pop(phase, None)
            latest[phase] = OUTCOMES[status]
    if not latest:
        return "Progress unknown. No complete, recognized entries."
    rows = [f"  {phase} was {status}." for phase, status in latest.items()]
    if unreadable:
        rows.append("  Some entries were unreadable. Later progress is unknown.")
    return "Saved phase history (latest readable entry per phase)\n" + "\n".join(rows)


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
    progress_records = 0
    with pending.open("x", encoding="utf-8") as index:
        def warn(message):
            nonlocal warnings
            warnings += 1
            print("CHECK", message, file=index, flush=True)

        print("If this file is named INCOMPLETE.txt, check the warnings below.",
              "If the final file count is missing, the copy was interrupted.",
              "Saved text only. Original results may be incomplete or outdated.",
              "Treat all files as private, untrusted text. Do not execute them.",
              "A finished phase does not prove the whole run finished.",
              "Missing phases have unknown status. Records may span multiple runs.",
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
                if name == ".nmapReconFlow.state":
                    progress_records += 1
                    print(explain_progress(output, changed), file=index, flush=True)
                if changed:
                    warn("File changed while being copied. Check " + label)
                elif size == 0:
                    warn("Empty file " + label)
        if not progress_records:
            print("Progress unknown. No phase record was copied.", file=index)
        if not copied:
            warn("No reports copied. Check that you selected the results folder.")
        print(f"{copied} files copied. {warnings} warnings.", file=index)
    if not warnings:
        pending.rename(folder / "INDEX.txt")
    return copied, warnings


def matches_index(directory, name, size, expected, destination=None):
    with open_regular(directory, name) as src:
        before = os.fstat(src.fileno())
        if before.st_size != size:
            return False
        with ExitStack() as stack:
            dest = stack.enter_context(destination.open("xb")) if destination else None
            digest = hashlib.sha256()
            remaining = size
            while remaining:
                chunk = src.read(min(remaining, 1024 * 1024))
                if not chunk:
                    return False
                if dest:
                    dest.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            after = os.fstat(src.fileno())
            return (digest.hexdigest() == expected and after.st_size == size
                    and after.st_mtime_ns == before.st_mtime_ns)


def recover_file(directory, name, size, expected, recovery):
    # Hash the exact bytes being saved. Only publish a matching file.
    temp = recovery / (name + ".partial") if recovery else None
    try:
        if not matches_index(directory, name, size, expected, temp):
            return False
        if temp:
            temp.rename(recovery / name)
        return True
    finally:
        if temp and temp.exists():
            temp.unlink()


def verify(folder, destination=None):
    """Check only numbered local copies. Never open original paths from the index."""
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    with ExitStack() as stack:
        stack.callback(os.close, directory)
        names = set(os.listdir(directory))
        indexes = names & {"INDEX.txt", "INCOMPLETE.txt"}
        if len(indexes) != 1:
            raise ValueError("Choose a private copy folder with exactly one index file.")
        index_name = indexes.pop()
        index = stack.enter_context(open_regular(directory, index_name))
        recovery = notes = None
        if destination is not None:
            parent = destination.resolve(strict=True)
            source = folder.resolve(strict=True)
            if source == parent or source in parent.parents:
                raise ValueError("Choose a destination outside the private copy folder.")
            recovery = Path(tempfile.mkdtemp(prefix="recovered-reports-", dir=parent))
            print("Recovered files folder", ascii(str(recovery)), flush=True)
            notes = stack.enter_context((recovery / "RECOVERY.txt").open("x", encoding="utf-8"))
            print("Only numbered files matching their saved fingerprints are included.",
                  "Read as private text. A match cannot prove that the original work finished.",
                  "If the final count is missing, recovery stopped early. Keep the backup.",
                  sep="\n", file=notes, flush=True)

        def report(*parts):
            print(*parts)
            if notes:
                print(*parts, file=notes, flush=True)

        seen = set()
        matched = 0
        problems = index_name == "INCOMPLETE.txt"
        if problems:
            report("The copy was interrupted or has warnings. Checking saved files.")
        last = b""
        for line in iter(lambda: index.readline(65536), b""):
            if not line.endswith(b"\n"):
                report("The index has a broken or oversized line. Check the original folder.")
                problems = True
                last = b""
                break
            last = line
            entry = re.match(rb"([0-9]{4,20}\.txt) \| ([0-9]{1,20}) \| ([0-9a-f]{64}) \| ", line)
            if not entry:
                continue
            name = entry[1].decode("ascii")
            if name in seen:
                problems = True
                report("Repeated file number in index.", name)
                continue
            if name != f"{len(seen) + 1:04}.txt":
                problems = True
                report("Unexpected file number in index.", name)
            seen.add(name)
            try:
                valid = recover_file(directory, name, int(entry[2]), entry[3].decode("ascii"), recovery)
            except (OSError, ValueError) as error:
                if isinstance(error, OSError) and error.errno in (errno.ENOSPC, errno.EDQUOT, errno.EROFS):
                    raise
                valid = False
            if valid:
                matched += 1
                if notes:
                    # Original names are untrusted display labels, never paths.
                    label = ascii(line[entry.end():].rstrip().decode("utf-8", "replace"))[1:-1]
                    print("Recovered", name, "from", label, file=notes, flush=True)
                    if label.rstrip("'\"").endswith(".nmapReconFlow.state"):
                        print(explain_progress(recovery / name, False), file=notes, flush=True)
            else:
                report("Check", name, "(missing, changed or unsafe to read).")
                problems = True
        expected = f"{len(seen)} files copied. 0 warnings.\n".encode("ascii")
        if not seen or last != expected:
            problems = True
            report("No complete, warning-free file count was found.")
        for name in sorted(names - seen):
            if re.fullmatch(r"[0-9]+\.txt|.*\.partial", name, re.DOTALL):
                problems = True
                report("No verified index entry for", ascii(name))
        if notes:
            report("Files recovered:", matched)
            print("Open RECOVERY.txt in the new folder for details.")
        report(f"Matching files: {matched} of {len(seen)}.")
        if problems:
            report("Keep the originals. Review the warnings before relying on this copy.")
            return 1
        report("All copied files match the index. Original work may still be incomplete.")
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="Saved results folder or a private copy folder for --verify or --recover")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true",
                      help="Check a private copy folder against its index without writing files")
    mode.add_argument("--recover", action="store_true",
                      help="Save matching files from a private copy in a new folder")
    parser.add_argument("--destination", type=Path,
                        help="Existing parent folder for the private copy (default is your home folder)")
    args = parser.parse_args()
    if args.verify and args.destination:
        parser.error("--verify is read-only. Omit --destination.")
    os.umask(0o077)
    try:
        if args.verify:
            return verify(args.results)
        parent = args.destination or Path.home()
        if args.recover:
            return verify(args.results, parent)
        copied, warnings = preserve(args.results, parent)
    except (OSError, ValueError, RuntimeError) as error:
        action = "Verification" if args.verify else "Recovery" if args.recover else "Copy"
        print(action, "stopped.", ascii(str(error)), file=sys.stderr)
        return 2
    print(f"Files copied: {copied}.")
    if warnings:
        print("Open INCOMPLETE.txt for warnings. Keep the original folder.")
        return 1
    print("Open INDEX.txt to find your files. The original results may still be partial.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
