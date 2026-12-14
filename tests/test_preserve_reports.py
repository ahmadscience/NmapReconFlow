import hashlib
import importlib.util
from unittest.mock import patch
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "preserve_reports.py"


class OfflineCopy(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.src = self.root / "saved results"
        self.src.mkdir()

    def copy(self, expected=0, parent=None):
        previous = set(self.root.glob("private-reports-*"))
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(self.src), "--destination", str(parent or self.root)],
            capture_output=True, text=True, timeout=10, cwd=self.root,
        )
        self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
        created = set(self.root.glob("private-reports-*")) - previous
        if expected == 2:
            self.assertFalse(created)
            return
        self.assertEqual(len(created), 1)
        folder = created.pop()
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertTrue((folder / ("INDEX.txt" if not expected else "INCOMPLETE.txt")).is_file())
        for f in folder.iterdir():
            self.assertEqual(f.stat().st_mode & 0o077, 0)
        return folder

    def test_interrupted_without_summary(self):
        data = b'incomplete line\x00\xff'
        report = self.src / "nmapReconFlow_example.txt"
        report.write_bytes(data)
        (self.src / "nmapReconFlow.conf").write_text("private")
        folder = self.copy()
        self.assertEqual((folder / "0001.txt").read_bytes(), data)
        self.assertIn(hashlib.sha256(data).hexdigest(), (folder / "INDEX.txt").read_text())
        self.assertEqual(len(list(folder.iterdir())), 2)
        report.write_text("later")
        self.assertNotEqual(self.copy(), folder)
        self.assertEqual((folder / "0001.txt").read_bytes(), data)

    def test_multiple_folders_and_untrusted_text(self):
        for host in ("one", "two"):
            folder = self.src / host / "nmap"
            folder.mkdir(parents=True)
            (folder / "same.nmap").write_text(host)
            (folder.parent / ".nmapReconFlow.state").write_text("$(touch unexpected)")
        backup = self.copy()
        self.assertFalse((self.root / "unexpected").exists())
        self.assertEqual(len(list(backup.glob("[0-9]*.txt"))), 4)

    def test_special_files_and_partial_success(self):
        private = self.root / "outside"
        private.write_text("secret")
        (self.src / "summary.md").symlink_to(private)
        (self.src / "linked").symlink_to(self.root, target_is_directory=True)
        os.link(private, self.src / "hard.log")
        os.mkfifo(self.src / "pipe.log")
        (self.src / "saved.log").write_text("kept")
        folder = self.copy(1)
        self.assertEqual((folder / "0001.txt").read_text(), "kept")
        self.assertEqual(len(list(folder.iterdir())), 2)

    def test_interrupted_copy_never_claims_success(self):
        spec = importlib.util.spec_from_file_location("preserve_reports", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        (self.src / "a.log").write_text("first")
        (self.src / "b.log").write_text("second")
        original = module.copy_text

        def interrupt(directory, name, output):
            if name == "b.log":
                raise KeyboardInterrupt
            return original(directory, name, output)

        with patch.object(module, "copy_text", interrupt), self.assertRaises(KeyboardInterrupt):
            module.preserve(self.src, self.root)
        folder = next(self.root.glob("private-reports-*"))
        self.assertTrue((folder / "INCOMPLETE.txt").exists())
        self.assertFalse((folder / "INDEX.txt").exists())
        self.assertEqual((folder / "0001.txt").read_text(), "first")
        self.assertEqual((self.src / "b.log").read_text(), "second")

    def test_explains_outcomes_and_repeated_phases(self):
        (self.src / ".nmapReconFlow.state").write_bytes(
            b"Port=error\nScript=timeout\nUDP=skipped\nPort=done\r\nFull=error\n"
        )
        index = (self.copy() / "INDEX.txt").read_text()
        self.assertIn("Port was recorded as finished", index)
        self.assertNotIn("Port was unfinished", index)
        self.assertIn("Script was unfinished (time limit reached)", index)
        self.assertIn("UDP was skipped", index)
        self.assertIn("Full was unfinished (error)", index)

    def test_torn_and_untrusted_progress(self):
        (self.src / ".nmapReconFlow.state").write_bytes(
            b"Port=done\n" + b"x" * 128 + b"Full=done\n\xff=bad\nsecret=done\nScript=done"
        )
        index = (self.copy() / "INDEX.txt").read_text()
        self.assertIn("Port was recorded as finished", index)
        self.assertIn("Later progress is unknown", index)
        self.assertNotIn("Full was", index)
        self.assertNotIn("Script was", index)
        self.assertNotIn("secret", index)

    def test_no_phase_record(self):
        (self.src / "summary.md").write_text("partial")
        folder = self.copy()
        self.assertIn("Progress unknown", (folder / "INDEX.txt").read_text())

    def test_new_progress_files_and_partial_output(self):
        nmap = self.src / "nmap"
        nmap.mkdir()
        (nmap / "Full_host.nmap.partial.20261214_010203").write_text("no footer")
        (self.src / ".nmapReconFlow.events").write_text(
            "1797209348|2026-12-14T10:00:00Z|Full|start|\n")
        (self.src / "progress.md").write_text("# Progress record\nState: running\n")
        (self.src / ".nmapReconFlow.state").write_text(
            "# 1797209348 2026-12-14T10:00:00Z\nFull=running\n")
        folder = self.copy()
        index = (folder / "INDEX.txt").read_text()
        self.assertIn("Full was unfinished (no finish recorded)", index)
        labels = [line.rsplit(" | ", 1)[-1].strip("'\"") for line in index.splitlines()
                  if " | " in line and not line.startswith("File number")]
        self.assertIn("progress.md", labels)
        self.assertIn(".nmapReconFlow.events", labels)
        self.assertIn("nmap/Full_host.nmap.partial.20261214_010203", labels)
        self.assertEqual(len(list(folder.glob("[0-9]*.txt"))), 4)

    def test_comments_only_state_is_unknown(self):
        (self.src / ".nmapReconFlow.state").write_text("# 1797209348 2026-12-14T10:00:00Z\n")
        folder = self.copy()
        index = (folder / "INDEX.txt").read_text()
        self.assertIn("No complete, recognized entries", index)

    def verify(self, folder, status):
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--verify", str(folder)],
            capture_output=True, text=True, cwd=self.root, timeout=10,
        )
        self.assertEqual(result.returncode, status, result.stderr + result.stdout)
        return result.stdout

    def test_verify_read_only_without_source(self):
        report = self.src / "summary.md"
        report.write_text("private")
        folder = self.copy()
        report.unlink()
        self.src.rmdir()
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()}
        self.assertIn("1 of 1", self.verify(folder, 0))
        after = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()}
        self.assertEqual(before, after)

    def test_verify_same_length_change_and_missing_file(self):
        (self.src / "summary.md").write_text("abc")
        folder = self.copy()
        file = folder / "0001.txt"
        file.write_text("xyz")
        self.assertIn("Check 0001.txt", self.verify(folder, 1))
        file.unlink()
        self.assertIn("0 of 1", self.verify(folder, 1))

    def test_verify_rejects_links_and_pipes(self):
        report = self.src / "summary.md"
        report.write_text("private")
        folder = self.copy()
        file = folder / "0001.txt"
        file.unlink()
        file.symlink_to(report)
        self.assertIn("0 of 1", self.verify(folder, 1))
        file.unlink()
        os.mkfifo(file)
        self.assertIn("0 of 1", self.verify(folder, 1))
        index = folder / "INDEX.txt"
        index.unlink()
        index.symlink_to(report)
        self.verify(folder, 2)

    def test_verify_partial_copy_and_bad_index(self):
        (self.src / "saved.log").write_text("kept")
        folder = self.copy()
        index = folder / "INDEX.txt"
        index.write_text(index.read_text().rsplit("1 files copied.", 1)[0])
        index.rename(folder / "INCOMPLETE.txt")
        (folder / "0002.partial").write_text("unfinished")
        message = self.verify(folder, 1)
        self.assertIn("1 of 1", message)
        self.assertIn("0002.partial", message)
        index.touch()
        self.verify(folder, 2)
        self.verify(self.src, 2)

    def test_verify_unexpected_file_numbers(self):
        (self.src / "saved.log").write_text("kept")
        folder = self.copy()
        index = folder / "INDEX.txt"
        index.write_text(index.read_text().replace("0001.txt", "../0001.txt"))
        self.assertIn("No verified index entry", self.verify(folder, 1))

    def test_verify_oversized_index_record(self):
        (self.src / "saved.log").write_text("kept")
        folder = self.copy()
        index = folder / "INDEX.txt"
        index.write_bytes(b"x" * 65536 + b"\n" + index.read_bytes())
        self.assertIn("oversized", self.verify(folder, 1))

    def recover(self, folder, status=0, destination=None):
        before = set(self.root.glob("recovered-reports-*"))
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--recover", str(folder),
             "--destination", str(destination or self.root)],
            capture_output=True, text=True, cwd=self.root, timeout=10,
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        created = set(self.root.glob("recovered-reports-*")) - before
        if status == 2:
            self.assertFalse(created)
            return
        self.assertEqual(len(created), 1)
        recovered = created.pop()
        self.assertEqual(recovered.stat().st_mode & 0o777, 0o700)
        for path in recovered.iterdir():
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.assertIn("Files recovered:", (recovered / "RECOVERY.txt").read_text())
        return recovered

    def test_recover_without_original_and_repeat(self):
        report = self.src / ".nmapReconFlow.state"
        report.write_text("Port=done\nScript=timeout\n")
        backup = self.copy()
        report.unlink()
        self.src.rmdir()
        before = {f: f.read_bytes() for f in backup.iterdir()}
        recovered = self.recover(backup)
        self.assertEqual((recovered / "0001.txt").read_bytes(), before[backup / "0001.txt"])
        self.assertIn("time limit reached", (recovered / "RECOVERY.txt").read_text())
        self.assertNotEqual(recovered, self.recover(backup))
        self.assertEqual(before, {f: f.read_bytes() for f in backup.iterdir()})

    def test_recover_only_matching_files(self):
        for name in ("a.log", "b.log", "c.log"):
            (self.src / name).write_text(name)
        backup = self.copy()
        (backup / "0001.txt").write_text("x.log")
        (backup / "0002.txt").unlink()
        recovered = self.recover(backup, 1)
        self.assertEqual(sorted(f.name for f in recovered.iterdir()), ["0003.txt", "RECOVERY.txt"])
        self.assertEqual((recovered / "0003.txt").read_text(), "c.log")
        notes = (recovered / "RECOVERY.txt").read_text()
        self.assertIn("Check 0001.txt", notes)
        self.assertIn("Check 0002.txt", notes)

    def test_recover_partial_index_and_ignore_untrusted_paths(self):
        (self.src / "a.log").write_text("kept")
        backup = self.copy()
        index = backup / "INDEX.txt"
        raw = index.read_text().replace("a.log", "../../outside")
        (backup / "INCOMPLETE.txt").write_text(raw + "torn")
        index.unlink()
        (backup / "0002.partial").write_text("discard")
        recovered = self.recover(backup, 1)
        self.assertEqual((recovered / "0001.txt").read_text(), "kept")
        self.assertFalse((self.root / "outside").exists())
        self.assertEqual(len(list(recovered.iterdir())), 2)

    def test_recover_rejects_unsafe_files_and_destinations(self):
        original = self.src / "saved.log"
        original.write_text("private")
        backup = self.copy()
        self.recover(backup, 2, backup)
        (backup / "0001.txt").unlink()
        (backup / "0001.txt").symlink_to(original)
        recovered = self.recover(backup, 1)
        self.assertEqual([p.name for p in recovered.iterdir()], ["RECOVERY.txt"])
        (backup / "INDEX.txt").unlink()
        (backup / "INDEX.txt").symlink_to(original)
        self.recover(backup, 2)

    def test_recover_after_missing_index_row(self):
        for name in ("a.log", "b.log", "c.log"):
            (self.src / name).write_text(name)
        backup = self.copy()
        index = backup / "INDEX.txt"
        index.write_text("".join(row for row in index.read_text().splitlines(True)
                                 if not row.startswith("0002.txt ")))
        recovered = self.recover(backup, 1)
        self.assertEqual((recovered / "0003.txt").read_text(), "c.log")
        self.assertFalse((recovered / "0002.txt").exists())

    def test_empty(self):
        self.copy(1)
        (self.src / "summary.md").touch()
        self.copy(1)

    def test_reject_nested_destination_or_missing_source(self):
        self.copy(2, self.src)
        self.src.rmdir()
        self.copy(2)


if __name__ == "__main__":
    unittest.main()
