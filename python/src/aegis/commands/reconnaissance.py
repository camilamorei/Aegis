"""Command handlers for subdomain enumeration and domain reconnaissance."""

import sys
import time
from collections import Counter


def run_subdomains(
    args,
    parser,
    *,
    load_wordlist,
    enumerate_subdomains,
    start_command,
    finish_command,
    export_reports,
    table,
    terminal_status,
):
    """Execute subdomain enumeration."""
    start_command(
        "Subdomain Enumeration",
        "Domain",
        args.domain,
        [("Workers", args.workers)],
    )

    try:
        wordlist = (
            load_wordlist(args.wordlist)
            if args.wordlist
            else None
        )

        start_time = time.perf_counter()

        results = enumerate_subdomains(
            args.domain,
            wordlist=wordlist,
            max_workers=args.workers,
        )

        elapsed = time.perf_counter() - start_time

        if results:
            table(
                ["SUBDOMAIN", "IPV4", "IPV6"],
                [
                    [
                        result["subdomain"],
                        result["ipv4"],
                        result["ipv6"],
                    ]
                    for result in results
                ],
            )
        else:
            terminal_status(
                "No subdomains found.",
                "warning",
            )

        finish_command(
            f"{len(results)} subdomain(s) found.",
            elapsed,
        )

        export_reports(
            args,
            "subdomains",
            args.domain,
            results,
        )

    except ValueError as error:
        parser.error(str(error))

    except RuntimeError as error:
        print(f"[AEGIS] {error}", file=sys.stderr)
        sys.exit(1)


def run_reconnaissance(
    args,
    parser,
    *,
    load_wordlist,
    run_recon,
    start_command,
    export_reports,
    table,
    section,
    terminal_status,
):
    """Execute full domain reconnaissance."""
    start_command(
        "Domain Reconnaissance",
        "Target",
        args.target,
        [("Workers", args.workers)],
    )

    try:
        wordlist = (
            load_wordlist(args.wordlist)
            if args.wordlist
            else None
        )

        start_time = time.perf_counter()

        results = run_recon(
            args.target,
            wordlist=wordlist,
            max_workers=args.workers,
        )

        elapsed = time.perf_counter() - start_time

        if results:
            table(
                ["MODULE", "STATUS", "DETAILS"],
                [
                    [
                        result["module"],
                        result["status"],
                        result["details"] or result["error"],
                    ]
                    for result in results
                ],
            )
        else:
            terminal_status(
                "No reconnaissance results returned.",
                "warning",
            )

        states = Counter(
            result["status"]
            for result in results
        )

        section("Recon Summary")
        terminal_status(
            f"{states['SUCCESS']} successful result(s), "
            f"{states['ERROR']} error(s).",
            "success" if not states["ERROR"] else "warning",
        )
        terminal_status(
            f"Recon completed in {elapsed:.2f} seconds.",
            "info",
        )

        export_reports(
            args,
            "recon",
            args.target,
            results,
        )

        if states["ERROR"]:
            sys.exit(1)

    except ValueError as error:
        parser.error(str(error))
