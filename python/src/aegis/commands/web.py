"""Command handlers for HTTP and TLS analysis."""

import sys


def run_http(
    args,
    parser,
    *,
    analyze_http,
    start_command,
    finish_command,
    export_reports,
    table,
    terminal_status,
):
    """Execute HTTP security header analysis."""
    start_command(
        "HTTP Header Analysis",
        "URL",
        args.url,
    )

    try:
        results = analyze_http(args.url)

        if results:
            table(
                ["HEADER", "STATUS", "VALUE"],
                [
                    [
                        result["header"],
                        result["status"],
                        result["value"][:100],
                    ]
                    for result in results
                ],
            )
        else:
            terminal_status(
                "No HTTP headers returned.",
                "warning",
            )

        missing = sum(
            result["status"] == "MISSING" for result in results
        )

        finish_command(
            f"{missing} security header(s) missing.",
            level="warning" if missing else "success",
        )

        export_reports(
            args,
            "http",
            args.url,
            results,
        )

    except ValueError as error:
        parser.error(str(error))

    except RuntimeError as error:
        print(f"[AEGIS] {error}", file=sys.stderr)
        sys.exit(1)


def run_tls(
    args,
    parser,
    *,
    analyze_tls,
    start_command,
    finish_command,
    export_reports,
    table,
    terminal_status,
):
    """Execute TLS analysis."""
    start_command(
        "TLS Analysis",
        "Target",
        f"{args.target}:{args.port}",
    )

    try:
        results = analyze_tls(args.target, args.port)

        if results:
            table(
                ["FIELD", "VALUE"],
                [
                    [
                        result["field"],
                        result["value"][:200],
                    ]
                    for result in results
                ],
            )
        else:
            terminal_status(
                "No TLS information returned.",
                "warning",
            )

        finish_command(
            f"{len(results)} TLS field(s) analyzed."
        )

        export_reports(
            args,
            "tls",
            args.target,
            results,
        )

    except ValueError as error:
        parser.error(str(error))

    except RuntimeError as error:
        print(f"[AEGIS] {error}", file=sys.stderr)
        sys.exit(1)

