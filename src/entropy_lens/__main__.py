"""CLI for entropy-lens: analyze <file> | demo --dir DIR."""
from __future__ import annotations

import argparse
import html
import json
import os
import sys

from . import Report, analyze


def render_text(report: Report) -> str:
    lines = [
        f"entropy-lens: {report.path} ({report.size} bytes, window={report.window})",
        f"high-entropy windows: {report.high_count}/{len(report.windows)}",
    ]
    for r in report.ranges:
        lines.append(
            f"  suspicious [0x{r.start:08x}..0x{r.end:08x}] "
            f"peak={r.peak:.3f} bits/byte across {r.windows} window(s)"
        )
    for note in report.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)


def render_html(report: Report) -> str:
    cells = []
    for w in report.windows:
        color = {
            "low": "#2b6cb0",
            "medium": "#38b2ac",
            "high": "#dd6b20",
            "critical": "#c53030",
        }[w.kind]
        tip = html.escape(f"offset 0x{w.offset:08x} | entropy {w.entropy:.3f} | {w.kind}")
        cells.append(
            f'<div class="cell" style="background:{color}" title="{tip}"></div>'
        )
    ranges = "".join(
        f"<li>[0x{r.start:08x}..0x{r.end:08x}] peak {r.peak:.3f} across {r.windows} window(s)</li>"
        for r in report.ranges
    ) or "<li>none</li>"
    notes = "".join(f"<li>{html.escape(n)}</li>" for n in report.notes)
    return f"""<!doctype html>
<meta charset="utf-8">
<title>entropy-lens · {html.escape(report.path)}</title>
<style>
 body{{font-family:ui-sans-serif,system-ui,'Segoe UI',sans-serif;background:#0d1117;color:#e6edf3;margin:32px}}
 h1{{font-size:20px}} .meta{{color:#8b949e;font-size:13px;margin-bottom:20px}}
 .grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(10px,1fr));gap:2px;max-width:1000px}}
 .cell{{height:10px;border-radius:2px}} .cell:hover{{outline:2px solid #fff;z-index:2}}
 .legend span{{display:inline-block;width:12px;height:12px;border-radius:2px;margin-right:6px;vertical-align:-1px}}
 .legend{{font-size:13px;margin:20px 0}} footer{{font-size:12px;color:#8b949e;margin-top:28px}}
</style>
<h1>entropy-lens · {html.escape(report.path)}</h1>
<div class="meta">{report.size} bytes · window {report.window} · {report.high_count}/{len(report.windows)} high-entropy windows · hover a cell for exact offset</div>
<div class="grid">{''.join(cells)}</div>
<div class="legend">
 <span style="background:#2b6cb0"></span>low &lt;4.0
 <span style="background:#38b2ac"></span>medium
 <span style="background:#dd6b20"></span>high &ge;6.5
 <span style="background:#c53030"></span>critical &ge;7.5 bits/byte
</div>
<h3>Suspicious regions</h3><ul>{ranges}</ul>
<h3>Notes</h3><ul>{notes}</ul>
<footer>Every colour maps to a byte offset and a Shannon value in bits/byte — verified, not trusted.</footer>
"""


def build_demo(directory: str) -> list[str]:
    """Create three fixture files: plain text, random payload, embedded payload."""
    os.makedirs(directory, exist_ok=True)
    paths: list[str] = []
    plain = (b"the quick brown fox jumps over the lazy dog\n" * 20)
    p1 = os.path.join(directory, "text.bin")
    with open(p1, "wb") as fh:
        fh.write(plain)
    paths.append(p1)
    p2 = os.path.join(directory, "random.bin")
    with open(p2, "wb") as fh:
        fh.write(bytes((i * 37 + 11) % 256 for i in range(2048)))
    paths.append(p2)
    p3 = os.path.join(directory, "embedded.bin")
    with open(p3, "wb") as fh:
        fh.write(plain + bytes((i * 73 + 5) % 256 for i in range(1024)) + plain)
    paths.append(p3)
    return paths


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="entropy-lens")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyze a file")
    a.add_argument("file")
    a.add_argument("--window", type=int, default=256)
    a.add_argument("--format", choices=("text", "json", "html"), default="text")
    a.add_argument("--output")
    d = sub.add_parser("demo", help="generate demo fixtures and analyze them")
    d.add_argument("--dir", required=True)
    d.add_argument("--window", type=int, default=256)
    d.add_argument("--format", choices=("text", "json", "html"), default="text")
    d.add_argument("--output")
    args = ap.parse_args(argv)

    if args.cmd == "demo":
        paths = build_demo(args.dir)
    else:
        paths = [args.file]

    reports = []
    for path in paths:
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            reports.append(analyze(data, path=os.path.basename(path), window=args.window))
        except (OSError, ValueError) as exc:
            print(f"entropy-lens: error: {exc}", file=sys.stderr)
            return 2

    if len(reports) == 1:
        report = reports[0]
        if args.format == "json":
            out = json.dumps(report.as_dict(), indent=2, ensure_ascii=False)
        elif args.format == "html":
            out = render_html(report)
        else:
            out = render_text(report)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(out)
            print(f"wrote {args.output}")
        else:
            print(out)
    else:
        if args.format == "json":
            print(json.dumps([r.as_dict() for r in reports], indent=2, ensure_ascii=False))
        else:
            for report in reports:
                print(render_text(report))
                print()
        if args.format == "html":
            combined = "\n<hr>\n".join(render_html(r) for r in reports)
            target = args.output or os.path.join(args.dir, "report.html")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(combined)
            print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
