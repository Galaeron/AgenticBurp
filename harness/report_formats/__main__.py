"""python -m harness.report_formats --target URL --format junit [--out PATH] [--fail-on SEVERITY]

Writes one export of what the store holds for the target's host. Sends nothing.

--out names a file, or for hackerone and bugcrowd a folder that gets one Markdown file per
issue. Without it the export goes to standard output (not for a PDF).

Exit code: 0 done; 2 wrong arguments; 4 no Chromium for a PDF. With --fail-on also: 1 when
an open proven issue has that severity or a higher one, 3 when nothing was tested or the
newest run did not finish.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from harness.report_formats import export, junit, pdf, submissions
from harness.report_formats import items as it

EXIT_NO_BROWSER = 4
_PLATFORMS = (submissions.HACKERONE, submissions.BUGCROWD)


def _parser() -> argparse.ArgumentParser:
    lines = (__doc__ or "").splitlines()
    parser = argparse.ArgumentParser(prog="python -m harness.report_formats", description=lines[2],
                                     epilog="\n".join(lines[7:]), formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", required=True, metavar="URL", help="any URL on the host")
    parser.add_argument("--format", required=True, choices=tuple(export.FORMATS), dest="name")
    parser.add_argument("--out", default="", metavar="PATH")
    parser.add_argument("--engagement-id", default="")
    parser.add_argument("--fail-on", default="", choices=("", *it.SEVERITIES), metavar="SEVERITY")
    return parser


def _write_texts(data: it.ReportData, platform: str, folder: Path) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    texts = submissions.submissions(data, platform)
    for text in texts:
        (folder / text["filename"]).write_text(text["markdown"], encoding="utf-8")
    return f"{len(texts)} submission text(s) in {folder}. {it.left_out_line(data)}".strip()


def main(argv: list[str] | None = None) -> int:
    from harness import config_model
    parser = _parser()
    args = parser.parse_args(argv)
    if "://" not in args.target:
        parser.error("--target needs a full URL, such as https://app.example.test/")
    if _is_pdf(args.name) and not args.out:
        parser.error("a PDF needs --out")
    config = config_model.load_config()
    data = it.gather(args.target, config=config, engagement_id=args.engagement_id)
    if args.out and args.name in _PLATFORMS:
        print(_write_texts(data, args.name, Path(args.out)), file=sys.stderr)
    else:
        try:
            made = asyncio.run(export.make(args.target, args.name, config=config,
                                           engagement_id=args.engagement_id, data=data))
        except pdf.NoBrowser as exc:
            print(exc, file=sys.stderr)
            return EXIT_NO_BROWSER
        if args.out:
            Path(args.out).write_bytes(made.content)
            print(f"Wrote {args.out}. {it.left_out_line(data)}".strip(), file=sys.stderr)
        else:
            sys.stdout.buffer.write(made.content)
            sys.stdout.buffer.flush()
    return junit.exit_code(data, args.fail_on) if args.fail_on else 0


def _is_pdf(name: str) -> bool:
    return export.FORMATS[name][1] == "application/pdf"


if __name__ == "__main__":
    sys.exit(main())
