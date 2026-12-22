"""The setup steps in the READMEs point at things that exist: every relative
link, every file a step names, and every CI job "How each one is tested"
names. A step that names a renamed file fails here, not on a reader."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
READMES = ["README.md", "ports/node/README.md", "ports/php/README.md", "ports/openresty/README.md", "docs/port-scans.md"]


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


def slug(heading):
    """The anchor GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


class Anchors(unittest.TestCase):
    def test_every_link_within_the_readme_names_a_heading(self):
        text = read("README.md")
        anchors = {slug(h) for h in re.findall(r"^#{2,4} (.+)$", text, re.M)}
        links = re.findall(r"\]\(#([^)]+)\)", text)
        self.assertGreater(len(links), 8)
        for link in links:
            with self.subTest(link=link):
                self.assertIn(link, anchors)

    def test_the_lure_table_has_a_row_for_every_feature_below_it(self):
        text = section(read("README.md"), "Lure intelligence and deception")
        features = [h for h in re.findall(r"^### (.+)$", text, re.M) if h != "The line it does not cross"]
        self.assertGreaterEqual(len(features), 9)
        for heading in features:
            with self.subTest(heading=heading):
                self.assertIn(f"](#{slug(heading)}) |", text)
        self.assertIn("](docs/port-scans.md) |", text)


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


class Release(unittest.TestCase):
    """One version number for every implementation, and a changelog entry for it."""

    def test_every_version_is_the_same_and_the_changelog_s_latest(self):
        found = {}
        for path, rx in (("src/artex_shield/__init__.py", r'^__version__ = "([^"]+)"$'),
                         ("pyproject.toml", r'^version = "([^"]+)"$'),
                         ("ports/node/package.json", r'^  "version": "([^"]+)",$'),
                         ("ports/openresty/lib/resty/artex_shield.lua", r'\b_VERSION = "([^"]+)"'),
                         ("ports/php/artex-shield/artex-shield.php", r"^ \* Version: +(\S+)$"),
                         ("ports/php/artex-shield/readme.txt", r"^Stable tag: (\S+)$"),
                         ("CHANGELOG.md", r"^## (\d\S*) \(")):
            m = re.search(rx, read(path), re.M)
            self.assertIsNotNone(m, path)
            found[path] = m.group(1)
        self.assertEqual(len(set(found.values())), 1, found)
        entries = re.findall(r"^= (\d\S*) =$", read("ports/php/artex-shield/readme.txt"), re.M)
        self.assertEqual(entries[0], found["pyproject.toml"], "the plugin's changelog has no entry for it")

    def test_the_settings_the_changelog_names_exist(self):
        from dataclasses import fields
        from artex_shield import Config
        from artex_shield.proxy import Settings
        known = {f.name for f in fields(Config)} | {f.name for f in fields(Settings)}
        named = {n for n in re.findall(r"`([a-z0-9]+(?:_[a-z0-9]+)+)`", read("CHANGELOG.md"))} - {"waf_differential"}
        self.assertGreater(len(named), 10)
        self.assertEqual(named - known, set())


class PortScans(unittest.TestCase):
    """docs/port-scans.md shows the firewall files as they are, the files agree
    on the site's ports, and its ARTEX facts are from the baseline's commit."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("docs/port-scans.md")

    def test_the_page_shows_the_files_as_they_are(self):
        for path in ("examples/firewall/artex-scan.nft", "examples/firewall/artex-scan.iptables"):
            with self.subTest(path=path):
                self.assertIn(read(path), self.page)

    def test_the_files_list_the_same_ports(self):
        nft = re.search(r"^define SITE_PORTS = \{ ([0-9, ]+) \}$", read("examples/firewall/artex-scan.nft"), re.M)
        self.assertIsNotNone(nft)
        ports = {p.strip() for p in nft.group(1).split(",")}
        self.assertIn("22", ports)
        for path in ("examples/firewall/artex-scan.iptables", "examples/firewall/artex-scan.ip6tables"):
            with self.subTest(path=path):
                lists = re.findall(r"^-A ARTEX_SCAN -p tcp -m multiport --dports ([0-9,]+) -j RETURN$", read(path), re.M)
                self.assertEqual([set(found.split(",")) for found in lists], [ports])

    def test_its_artex_facts_are_from_the_baseline_s_commit(self):
        import json
        commit = json.loads(read("tools/artex_baseline.json"))["artex_commit"]
        cited = set(re.findall(r"https://github\.com/BaaRai/ARTEX/tree/([0-9a-f]{40})", self.page))
        self.assertEqual(cited, {commit}, "check the page's ARTEX facts again at the new commit")


class VersionStrings(unittest.TestCase):
    """docs/version-strings.md: its ARTEX facts are from the baseline's commit,
    and the proxy settings it shows are the proxy's."""

    def test_its_artex_facts_are_from_the_baseline_s_commit(self):
        import json
        commit = json.loads(read("tools/artex_baseline.json"))["artex_commit"]
        cited = set(re.findall(r"https://github\.com/BaaRai/ARTEX/tree/([0-9a-f]{40})", read("docs/version-strings.md")))
        self.assertEqual(cited, {commit}, "check the page's ARTEX facts again at the new commit")

    def test_its_list_is_the_proxys_less_server(self):
        from artex_shield.proxy import VERSION_HEADERS, Settings
        page = read("docs/version-strings.md")
        block = re.search(r"hide_headers = \[(.*?)\]", page, re.S)
        self.assertIsNotNone(block)
        listed = re.findall(r'"([^"]+)"', block.group(1))
        self.assertEqual(listed, [h for h in VERSION_HEADERS if h != "Server"])
        Settings(backend="http://127.0.0.1:1", hide_headers=listed, server_header="web")
