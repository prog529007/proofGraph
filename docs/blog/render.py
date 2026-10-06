#!/usr/bin/env python3
"""Render the review draft, without changing ProofGraph's runtime dependencies.

    python3 docs/blog/render.py

Install the optional renderer dependency from requirements.txt if needed. Output
is a static page that can be opened directly, or served by any static web host.
"""

from __future__ import annotations

import argparse
from html import escape
from pathlib import Path
import re
import unicodedata

try:
    from markdown_it import MarkdownIt
except ImportError as exc:
    raise SystemExit(
        "The blog renderer needs markdown-it-py. Install the isolated dependency "
        "with: python3 -m pip install -r docs/blog/requirements.txt"
    ) from exc


HERE = Path(__file__).resolve().parent


def slug(text: str) -> str:
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", ascii_text.lower()).strip("-") or "section"


def plain_heading(inline) -> str:
    """Keep inline code and link labels while dropping Markdown formatting."""
    return "".join(
        token.content if token.type in {"text", "code_inline", "image"} else " "
        if token.type in {"softbreak", "hardbreak"}
        else ""
        for token in inline.children or []
    )


def render(source: str) -> str:
    md = MarkdownIt("commonmark", {"html": False, "typographer": False}).enable("table")
    tokens = md.parse(source)
    title = "ProofGraph: a research worklog"
    headings = []
    used_ids: dict[str, int] = {}
    for index, token in enumerate(tokens):
        if token.type != "heading_open":
            continue
        label = plain_heading(tokens[index + 1])
        if token.tag == "h1":
            title = label
        base_id = slug(label)
        used_ids[base_id] = used_ids.get(base_id, 0) + 1
        anchor = base_id if used_ids[base_id] == 1 else f"{base_id}-{used_ids[base_id]}"
        token.attrSet("id", anchor)
        if token.tag == "h2":
            headings.append((anchor, label))

    # Scroll just the table on a small screen, never the entire article.
    default_table_open = md.renderer.rules.get("table_open")
    default_table_close = md.renderer.rules.get("table_close")

    def table_open(items, index, options, env):
        inner = (
            default_table_open(items, index, options, env)
            if default_table_open
            else md.renderer.renderToken(items, index, options, env)
        )
        return '<div class="table-scroll" tabindex="0" role="region" aria-label="Scrollable data table">\n' + inner

    def table_close(items, index, options, env):
        inner = (
            default_table_close(items, index, options, env)
            if default_table_close
            else md.renderer.renderToken(items, index, options, env)
        )
        return inner + "</div>\n"

    md.renderer.rules["table_open"] = table_open
    md.renderer.rules["table_close"] = table_close
    default_image = md.renderer.rules["image"]

    def image_with_full_size_link(items, index, options, env):
        rendered = default_image(items, index, options, env)
        source = items[index].attrGet("src") or ""
        if not source.lower().endswith(".svg") or ":" in source:
            return rendered
        return (
            f'<a class="diagram-link" href="{escape(source, quote=True)}">'
            + rendered
            + '<span class="figure-zoom">Open full-size diagram ↗</span></a>'
        )

    md.renderer.rules["image"] = image_with_full_size_link
    body = md.renderer.render(tokens, md.options, {})
    toc = "\n".join(
        f'<li><a href="#{escape(anchor, quote=True)}">{escape(label)}</a></li>'
        for anchor, label in headings
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <meta name="description" content="A draft technical worklog about ProofGraph, adaptive mathematical discovery, and evidence that survives the research session.">
  <title>{escape(title)}</title>
  <link rel="stylesheet" href="theme.css">
</head>
<body>
  <a class="skip-link" href="#article">Skip to article</a>
  <header class="site-header">
    <a class="wordmark" href="#article">ProofGraph<span class="wordmark-note"> / research worklog</span></a>
    <a class="source-link" href="proofgraph-worklog.md">Read the source</a>
  </header>
  <div class="draft-banner" role="note">
    <strong>Draft for review.</strong> Illustrative benchmark numbers are not measurements.
  </div>
  <div class="layout">
    <aside class="sidebar" aria-label="Article navigation">
      <details class="toc" open>
        <summary>In this worklog</summary>
        <nav aria-label="Table of contents"><ol>{toc}</ol></nav>
      </details>
    </aside>
    <details class="toc mobile-toc">
      <summary>In this worklog</summary>
      <nav aria-label="Table of contents"><ol>{toc}</ol></nav>
    </details>
    <main id="article" class="article" tabindex="-1">
      <div class="article-eyebrow">Building a system for mathematical research</div>
      {body}
      <footer class="article-footer">
        <span>ProofGraph · working draft</span>
        <a href="#article">Back to the top ↑</a>
      </footer>
    </main>
  </div>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=HERE / "proofgraph-worklog.md")
    parser.add_argument("--output", type=Path, default=HERE / "index.html")
    args = parser.parse_args()
    if not args.source.is_file():
        parser.error(f"Article source not found: {args.source}")
    args.output.write_text(render(args.source.read_text(encoding="utf-8")), encoding="utf-8")
    print(f"Rendered {args.output}")


if __name__ == "__main__":
    main()
