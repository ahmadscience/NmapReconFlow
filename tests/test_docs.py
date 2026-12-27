"""Check that the documentation matches the repository. Offline, no packages.

Run from anywhere: python3 -I tests/test_docs.py
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = sorted([*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")])
FENCE = re.compile(r"^(```|~~~).*?^\1", re.M | re.S)


def read(path):
    return path.read_text(encoding="utf-8")


def anchors(path):
    """Heading anchors as GitHub builds them, including -1 for repeats."""
    seen, found = {}, set()
    for heading in re.findall(r"^#{1,6} (.+?)\s*$", FENCE.sub("", read(path)), re.M):
        text = re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", heading).lower()
        slug = re.sub(r"[^\w\- ]", "", text).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(f"{slug}-{count}" if count else slug)
    return found


def options(text):
    return set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", text))


class Docs(unittest.TestCase):
    def test_local_links_and_anchors(self):
        problems = []
        for doc in DOCS:
            text = re.sub(r"`[^`\n]*`", "", FENCE.sub("", read(doc)))
            for link in re.findall(r"\]\(([^)\s]+)\)", text):
                if re.match(r"[a-z]+:", link):
                    continue
                name, _, anchor = link.partition("#")
                target = (doc.parent / name).resolve() if name else doc
                if not target.exists():
                    problems.append(f"{doc.name}: missing file {link}")
                elif anchor and anchor not in anchors(target):
                    problems.append(f"{doc.name}: missing heading {link}")
        self.assertEqual([], problems)

    def test_one_title_per_page(self):
        for doc in DOCS:
            titles = re.findall(r"^# .+", FENCE.sub("", read(doc)), re.M)
            self.assertEqual(1, len(titles), doc.name)

    def test_options_match_the_parser(self):
        script = read(ROOT / "nmapReconFlow.sh")
        parser = script[script.index("# Parse flags"):script.index("# Load configuration")]
        retired = {"--brute", "--nuclei", "--screenshots"}
        cases = "\n".join(re.findall(r"^\s+(-[^)\n]*)\)", parser, re.M))
        real = options(cases) - retired
        readme = read(ROOT / "README.md")
        usage = readme[readme.index("\n## Usage"):readme.index("\n### Examples")]
        self.assertEqual(real, options(usage))
        help_text = script[script.index("usage() {"):script.index("need_arg() {")]
        self.assertEqual(set(), real - options(help_text))

    def test_settings_are_accepted_and_used(self):
        example = read(ROOT / "nmapReconFlow.conf.example")
        config = read(ROOT / "lib/config.sh")
        parser = config[config.index("_read_settings()"):config.index("load_config()")]
        sources = [ROOT / "nmapReconFlow.sh", *(ROOT / "lib").glob("*.sh")]
        code = "\n".join(map(read, sources)).replace(parser, "")
        for name in re.findall(r"^# ([A-Z_]+)=", example, re.M):
            self.assertRegex(parser, rf"\b{name}\b", "not accepted")
            self.assertRegex(code, rf"(\$\{{?{name}\b(?!:=))|\b{name}\]", f"{name} has no effect")

    def test_no_em_or_en_dashes(self):
        names = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"],
                               capture_output=True, check=False).stdout.decode().split("\0")
        paths = [ROOT / name for name in names if name] or DOCS
        found = [path.name for path in paths
                 if path.is_file() and re.search("[\u2013\u2014]", read(path))]
        self.assertEqual([], found)


if __name__ == "__main__":
    unittest.main()
