"""Static guards for the README screens; they do not start a browser or the server."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "tools" / "ui_screenshots.py").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


class UiScreenshotTests(unittest.TestCase):
    def shot_names(self):
        block = SCRIPT.split("SHOTS = (", 1)[1].split("\n)\n", 1)[0]
        return re.findall(r'\("(ui-[a-z-]+\.png)"', block)

    def test_every_generated_image_is_committed_and_shown_in_the_readme(self):
        names = self.shot_names()
        self.assertGreaterEqual(len(names), 5)
        for name in names:
            with self.subTest(name=name):
                self.assertTrue((ROOT / "docs" / "images" / name).is_file())
                self.assertIn("docs/images/" + name, README)

    def test_readme_images_all_exist(self):
        for rel in re.findall(r"docs/images/[\w.-]+\.png", README):
            with self.subTest(rel=rel):
                self.assertTrue((ROOT / rel).is_file())

    def test_script_is_offline_and_self_contained(self):
        self.assertIn("127.0.0.1", SCRIPT)
        self.assertNotIn("https://", SCRIPT)
        self.assertIn("shutil.rmtree(work", SCRIPT)   # the throw-away state is removed
        self.assertTrue((ROOT / "cloud" / "e2e" / "fake_provider.py").is_file())


if __name__ == "__main__":
    unittest.main()
