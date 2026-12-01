"""Static regression guards; not runtime certification."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
HTML = (ROOT / "design/enterprise/index.html").read_text(encoding="utf-8")
ROADMAP = ROOT / "docs/jani_enterprise_proposals/07_ENTERPRISE_CONSOLIDATION.md"


class EnterprisePreviewTests(unittest.TestCase):
    def test_header_disclaims_live_data(self):
        self.assertIn("Fictional data and simulated actions. No live API connection", HTML)
        self.assertIn("+ready()}", HTML)
        self.assertIn("Design preview — fictional data", HTML)

    def test_existing_primitives_not_mislabeled(self):
        pages = HTML.split("var PAGES={", 1)[1].split("};", 1)[0]
        for name in ("people", "missions", "policy", "usage", "fleet", "audit"):
            with self.subTest(name=name):
                self.assertRegex(pages, rf"(?m)^ {name}:\[.*exists?;.*remains?\.',\s*'warn'\]")
        for stale in ("Needs building: directory sign-in", "one policy per deployment today",
                      "one gateway, fixed capacity today", "Works today"):
            self.assertNotIn(stale, pages)

    def test_evidence_links_and_phases(self):
        self.assertIn("07_ENTERPRISE_CONSOLIDATION.md", HTML)
        content = ROADMAP.read_text(encoding="utf-8")
        for phase in range(1, 9):
            self.assertIn(f"| E{phase} |", content)
        for target in re.findall(r"\]\(([^)]+)\)", content):
            if not target.startswith(("http://", "https://")):
                self.assertTrue((ROADMAP.parent / target).is_file(), target)

    def test_actions_are_simulated(self):
        self.assertIn("simulation only; no live action", HTML)
        self.assertIn("No live decision or audit record", HTML)
        self.assertIn("does not stop a live workspace", HTML)


if __name__ == "__main__":
    unittest.main()
