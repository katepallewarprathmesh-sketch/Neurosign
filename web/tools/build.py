#!/usr/bin/env python3
"""Build the dashboard: no bundler, no framework, no dependencies.

The page talks to Supabase's REST API directly from the browser using the public
key. That is safe here only because of the schema: the `authenticated` role has
SELECT and nothing else, RLS is forced, and the view is `security_invoker`. The
build step injects the project URL and publishable key, both of which are public
by design.

Deliberately no npm install: a supply chain is a liability in a security product,
and this page needs nothing that a <script> tag cannot do.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT  # index.html sits at the root for Vercel

DEFAULTS = {
    # The publishable key is public by design (it identifies the project, it
    # does not authorise writes -- RLS does that).
    "SUPABASE_URL": os.environ.get("SUPABASE_URL", ""),
    "SUPABASE_KEY": os.environ.get("SUPABASE_KEY", ""),
}


def main() -> int:
    PUBLIC.mkdir(parents=True, exist_ok=True)

    url = DEFAULTS["SUPABASE_URL"].strip()
    key = DEFAULTS["SUPABASE_KEY"].strip()
    if not url or not key:
        # Fail the build rather than shipping a page that silently shows nothing.
        print("error: SUPABASE_URL and SUPABASE_KEY must be set "
              "(env or build env vars)", file=sys.stderr)
        return 2

    html = (ROOT / "src" / "index.html").read_text()
    html = html.replace("__SUPABASE_URL__", url).replace("__SUPABASE_KEY__", key)
    if "__SUPABASE_" in html:
        print("error: unresolved placeholder in template", file=sys.stderr)
        return 2

    (PUBLIC / "index.html").write_text(html)
    print(f"wrote {PUBLIC / 'index.html'} ({len(html):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
