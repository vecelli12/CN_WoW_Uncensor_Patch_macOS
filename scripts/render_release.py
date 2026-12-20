"""Extract the one visible README changelog entry, with optional package hashes."""
import argparse
from pathlib import Path
import re


def _outline(lines):
    """Keep line numbers, hiding Markdown delimiters inside fenced examples."""
    fence = None
    for line in lines:
        if fence is None:
            opening = re.match(r" {0,3}(`{3,}|~{3,})(.*)$", line)
            if not opening or (opening[1][0] == "`" and "`" in opening[2]):
                yield line
                continue
            fence = opening[1]
        elif re.fullmatch(r" {0,3}" + fence + fence[0] + r"*[ \t]*", line):
            fence = None
        # Nonblank so a code block after the history cannot silently disappear.
        yield "[code]"
    if fence:
        raise ValueError("unterminated Markdown code fence")


def extract(readme, tag):
    # Accepted tags must survive the workflow's filename normalization unchanged.
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?", tag):
        raise ValueError("invalid release tag")

    lines = readme.split("\n")
    outline = list(_outline(lines))
    starts = [i + 1 for i, line in enumerate(outline) if line.rstrip() == "## 更新日志"]
    if len(starts) != 1:
        raise ValueError("expected one README changelog")
    start = starts[0]
    stop = next((i for i in range(start, len(lines)) if outline[i].startswith("## ")), len(lines))
    try:
        fold = outline.index("<details>", start, stop)
        end = outline.index("</details>", fold + 1, stop)
    except ValueError:
        raise ValueError("expected a folded history after the latest release") from None

    summary = re.fullmatch(r"<summary>([^<>]+)</summary>", outline[fold + 1])
    if not summary or not summary[1].strip():
        raise ValueError("expected a single nonempty history summary")
    if "\n".join(outline[end + 1:stop]).strip() not in ("", "---"):
        raise ValueError("unexpected content after the folded history")
    if any(re.search(r"</?(?:details|summary)\b", line, re.I)
           for line in outline[start:fold] + outline[fold + 2:end]):
        raise ValueError("unexpected details or summary markup")

    current = "\n".join(lines[start:fold]).strip()
    heading, _, body = current.partition("\n")
    if heading != "### " + tag or not body.strip():
        raise ValueError("empty entry or README version differs from tag")
    visible = "\n".join(outline[start:fold]).strip().partition("\n")[2]
    if re.search(r"^ {0,3}#{1,3}(?:[ \t]|$)", visible, re.M):
        raise ValueError("only the latest entry may be visible")
    return current + "\n"


def render(readme, tag, hashes=None):
    text = extract(readme, tag)
    if hashes is None:
        return text
    if len(hashes) != 3 or not all(re.fullmatch("[0-9a-f]{64}", value) for value in hashes):
        raise ValueError("expected three SHA-256 values")
    stem = "CN-WoW-Patcher-Mac-" + tag + "-arm64"
    names = [stem + ".dmg", stem + ".zip", "cnwow-helper"]
    return text + "\n### 校验和（SHA-256）\n\n" + "".join(
        f"* `{name}`　`{digest}`\n" for name, digest in zip(names, hashes)
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--sha256", nargs=3, metavar=("DMG", "ZIP", "HELPER"))
    args = parser.parse_args()
    readme = Path(__file__).resolve().parents[1] / "README.md"
    print(render(readme.read_text(encoding="utf-8"), args.tag, args.sha256), end="")
