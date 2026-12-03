"""The setup steps in the READMEs point at things that exist: every relative
link, every file a step names, and every CI job "How each one is tested"
names. A step that names a renamed file fails here, not on a reader."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
READMES = ["README.md", "ports/node/README.md", "ports/php/README.md", "ports/openresty/README.md"]


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def section(text, heading):
    """The text under a "## heading", up to the next "## "."""
    start = text.index("## " + heading + "\n")
    end = text.find("\n## ", start + 3)
    return text[start:end if end >= 0 else len(text)]


class Links(unittest.TestCase):
    def test_every_relative_link_resolves(self):
        for readme in READMES:
            for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", read(readme)):
                if re.match(r"[a-z]+://", target):
                    continue
                with self.subTest(readme=readme, link=target):
                    self.assertTrue(os.path.exists(os.path.join(ROOT, os.path.dirname(readme), target)))


class SetupSteps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = section(read("README.md"), "Which one fits your site")

    def test_every_repository_path_a_step_names_exists(self):
        named = set(re.findall(r"`((?:ports|examples|spec|tests)/[^`\s]+)`", self.text))
        named |= set(re.findall(r'"\$PWD/((?:ports|examples)/[^":]+)', self.text))
        self.assertGreaterEqual(len(named), 8, "the steps name the files they use")
        for path in sorted(named):
            with self.subTest(path=path):
                self.assertTrue(os.path.exists(os.path.join(ROOT, path)), path)

    def test_every_kind_of_site_has_its_steps(self):
        for kind in ("A Python app", "WordPress", "A Node app", "Any other PHP site", "A static site",
                     "Anything behind nginx", "Anything else"):
            with self.subTest(kind=kind):
                self.assertIn(f"| {kind}", self.text)
                self.assertIn(f"**{kind}", self.text.replace("**A Python app** (", "**A Python app (")
                              .replace("**A Node app** (", "**A Node app ("))

    def test_every_proxy_setting_is_in_proxy_toml_and_the_settings_table(self):
        from dataclasses import fields
        from artex_shield.proxy import Settings
        toml, readme = read("examples/proxy.toml"), read("README.md")
        for name in (f.name for f in fields(Settings) if f.name != "shield"):
            with self.subTest(setting=name):
                self.assertRegex(toml, rf"(?m)^#? ?{name} =")
                self.assertRegex(readme, rf"(?m)^\| `{name}`|^\| `\w+` / `{name}`|^\| `{name}` / `\w+`")

    def test_the_ci_jobs_it_names_are_the_workflow_s(self):
        jobs = set(re.findall(r"^  ([a-z][a-z0-9_-]*):\s*$", read(".github/workflows/tests.yml"), re.M))
        table = self.text[self.text.index("### How each one is tested"):]
        named = set(re.findall(r"^\| `([a-z][a-z0-9_-]*)`", table, re.M))
        self.assertEqual(named, jobs)


if __name__ == "__main__":
    unittest.main()


class ArtexTable(unittest.TestCase):
    """README's table of what ARTEX does names the ARTEX commit it was checked
    against: the one the weekly check's baseline records."""

    def test_the_commit_under_the_table_is_the_baseline_s(self):
        import json
        commit = json.loads(read("tools/artex_baseline.json"))["artex_commit"]
        table = section(read("README.md"), "What ARTEX does, and how each habit is used")
        m = re.search(r"Checked against ARTEX at \[`([0-9a-f]{12})`\]\(https://github\.com/BaaRai/ARTEX/tree/([0-9a-f]{40})\)",
                      table)
        self.assertIsNotNone(m, "the line naming the commit is missing")
        self.assertEqual((m.group(1), m.group(2)), (commit[:12], commit))

    def test_every_row_names_an_artex_file(self):
        table = section(read("README.md"), "What ARTEX does, and how each habit is used")
        rows = [line.split("|")[1:-1] for line in table.splitlines() if line.startswith("| ") and "---" not in line]
        self.assertGreater(len(rows), 10)
        for behaviour, source, defence in rows[1:]:
            self.assertTrue(source.strip(), behaviour)
