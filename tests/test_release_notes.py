import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from render_release import render

BODY = "### v3.0.1\n\n**升级提示**\n\n#### 1. 更新\n\n* 示例\n"
README = ("# Example\n\n## 更新日志\n\n" + BODY +
          "\n<details>\n<summary>历史</summary>\n\n### v3.0.0\n\n旧版\n</details>\n\n## 其他\n")
HASHES = ["a" * 64, "b" * 64, "c" * 64]


class ReleaseNotes(unittest.TestCase):
    def test_exact_body(self):
        self.assertEqual(render(README, "v3.0.1"), BODY)

    def test_footer_only(self):
        text = render(README, "v3.0.1", HASHES)
        self.assertEqual(text.split("\n### 校验和")[0], BODY)
        for label, digest in zip(["v3.0.1-arm64.dmg", "v3.0.1-arm64.zip", "cnwow-helper"], HASHES):
            self.assertIn(label + "`　`" + digest + "`", text)
        self.assertNotIn("旧版", text)

    def test_bad_tag(self):
        for tag in ["v3.0.0", "3.0.1", "v3.0.1/abc", "v3.0.1-rc.1", ""]:
            with self.assertRaises(ValueError, msg=tag):
                render(README, tag)

    def test_bad_readme(self):
        for doc in [README * 2, README.replace("更新日志", "历史"),
                    README.replace(BODY, "### v3.0.1\n\n"), README.replace(BODY, BODY * 2),
                    README.replace("<details>", "### v3.0.0\n\n<details>"),
                    README.replace("<details>", ""), README.replace("</details>", "")]:
            with self.assertRaises(ValueError, msg=doc):
                render(doc, "v3.0.1")

    def test_history_boundaries(self):
        for suffix in ("", "\n\n---", "\n\n---\n"):
            doc = README.replace("</details>", "</details>" + suffix)
            self.assertEqual(render(doc, "v3.0.1"), BODY)
        for suffix in ("\n\n### v2.9.9\n\nleaked", "\n<details><summary>broken</summary>",
                       "\n</details>", "x", "\n---\n\nextra", "\n~~~\nexample\n~~~"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                render(README.replace("</details>", "</details>" + suffix), "v3.0.1", HASHES)

    def test_bad_history_structure(self):
        for replacement in ("<summary>历史", "<summary></summary>", "<summary>  </summary>",
                            "<summary>历史</summary>\n<summary>again</summary>",
                            "<summary>历史</summary>\n<details open>\n</details>",
                            "<summary>历史</summary>\n<DETAILS>",
                            "<summary>历史</summary>\n</details>\n<details>"):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                render(README.replace("<summary>历史</summary>", replacement), "v3.0.1")

    def test_fences_preserve_code_not_headings(self):
        for opener, closer in [("```bash", "```"), ("   ~~~sh", "  ~~~~"),
                               ("````", "`````")]:
            example = (opener + "\n# comment\n## 更新日志\n### v1.0.0\n<details>\n"
                       "<summary>demo</summary>\n</details>\n" + closer + "\n")
            doc = README.replace(BODY, BODY + "\n" + example)
            with self.subTest(opener=opener):
                self.assertEqual(render(doc, "v3.0.1"), BODY + "\n" + example)
                with self.assertRaises(ValueError):
                    render(doc.replace(example, example + "### v2.9.9\n"), "v3.0.1")
        with self.assertRaises(ValueError):
            render(README.replace(BODY, BODY + "\n```bash\n# open\n"), "v3.0.1")

    def test_actual_prerelease_tag_and_names(self):
        # Keep README and the tag equal so a version mismatch cannot hide a malformed tag.
        for tag in ["v3.0.1-rc-", "v3.0.1-rc.", "v3.0.1-rc..1", "v3.0.1-.rc",
                    "v3.0.1--", "v3.0.1-rc/2", "v３.0.1"]:
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                render(README.replace("v3.0.1", tag), tag, HASHES)
        for tag in ["v3.0.1", "v3.0.1-rc.1", "v3.0.1-beta-test.2"]:
            result = render(README.replace("v3.0.1", tag), tag, HASHES)
            for ext in ("zip", "dmg"):
                self.assertIn(f"CN-WoW-Patcher-Mac-{tag}-arm64.{ext}", result)

    def test_bad_hash(self):
        for values in [[], HASHES[:2], ["", *HASHES[1:]], [*HASHES[:2], "g" * 64]]:
            with self.assertRaises(ValueError, msg=str(values)):
                render(README, "v3.0.1", values)


if __name__ == "__main__":
    unittest.main()
