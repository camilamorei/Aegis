"""Shared helpers for Aegis command handlers."""

from aegis.presentation.terminal import (
    banner,
    field,
    section,
)
from aegis.presentation.terminal import status as terminal_status
from aegis.reports.html_report import export_html
from aegis.reports.json_report import export_json


def start_command(title, target_label, target, extra_fields=None):
    """Render the common command header."""
    banner()
    section(title)
    field(target_label, target)

    if extra_fields:
        for label, value in extra_fields:
            field(label, value)


def finish_command(message, elapsed=None, level="success"):
    """Render a command summary and optional execution time."""
    section("Summary")
    terminal_status(message, level)

    if elapsed is not None:
        terminal_status(
            f"Completed in {elapsed:.2f} seconds.",
            "info",
        )


def export_reports(args, module, target, results):
    """Export results and report successful file creation."""
    if args.output:
        output_path = export_json(
            module=module,
            target=target,
            results=results,
            output=args.output,
        )

        terminal_status(
            f"JSON report saved: {output_path}",
            "success",
        )

    if args.html:
        html_path = export_html(
            module=module,
            target=target,
            results=results,
            output=args.html,
        )

        terminal_status(
            f"HTML report saved: {html_path}",
            "success",
        )
