"""Shared terminal presentation utilities for Aegis."""

import os
import sys


RESET = "\033[0m"
BOLD = "\033[1m"

COLORS = {
    "blue": "\033[38;5;75m",
    "cyan": "\033[38;5;116m",
    "green": "\033[38;5;114m",
    "yellow": "\033[38;5;221m",
    "red": "\033[38;5;203m",
    "white": "\033[38;5;252m",
    "gray": "\033[38;5;245m",
}


def supports_color(stream=None):
    """Return whether the terminal supports ANSI colors."""
    if "NO_COLOR" in os.environ:
        return False

    if os.environ.get("TERM", "").lower() == "dumb":
        return False

    stream = stream if stream is not None else sys.stdout
    is_terminal = getattr(stream, "isatty", None)

    return bool(is_terminal and is_terminal())


def colorize(text, color, bold=False, stream=None):
    """Apply terminal color to text when supported."""
    if not supports_color(stream):
        return str(text)

    code = COLORS.get(color)

    if code is None:
        return str(text)

    style = BOLD if bold else ""

    return f"{style}{code}{text}{RESET}"


def banner(stream=None):
    """Display the Aegis application banner."""
    stream = stream if stream is not None else sys.stdout

    width = 48
    title = " AEGIS "
    subtitle = "NETWORK RECONNAISSANCE"
    padding = max(0, width - len(title) - len(subtitle))
    line = "─" * width

    print(
        colorize("╭" + line + "╮", "blue", stream=stream),
        file=stream,
    )
    print(
        colorize("│", "blue", stream=stream)
        + colorize(title, "cyan", bold=True, stream=stream)
        + colorize(subtitle, "gray", stream=stream)
        + " " * padding
        + colorize("│", "blue", stream=stream),
        file=stream,
    )
    print(
        colorize("╰" + line + "╯", "blue", stream=stream),
        file=stream,
    )


def section(title, stream=None):
    """Display a section heading."""
    stream = stream if stream is not None else sys.stdout

    print(
        f"\n{colorize(title.upper(), 'cyan', bold=True, stream=stream)}",
        file=stream,
    )
    print(
        colorize("─" * 48, "gray", stream=stream),
        file=stream,
    )


def field(label, value, stream=None):
    """Display an aligned label and value."""
    stream = stream if stream is not None else sys.stdout

    label_text = str(label).upper().ljust(20)
    label_text = colorize(label_text, "gray", stream=stream)

    print(f"  {label_text} {value}", file=stream)


def status(message, level="info", stream=None):
    """Display a status message."""
    stream = stream if stream is not None else sys.stdout

    styles = {
        "success": ("✓", "green"),
        "info": ("i", "blue"),
        "warning": ("!", "yellow"),
        "error": ("✗", "red"),
    }

    symbol, color = styles.get(level, styles["info"])

    indicator = colorize(
        f"[{symbol}]",
        color,
        bold=True,
        stream=stream,
    )

    print(f"  {indicator} {message}", file=stream)


def separator(stream=None):
    """Display a subtle horizontal separator."""
    stream = stream if stream is not None else sys.stdout

    print(
        colorize("─" * 48, "gray", stream=stream),
        file=stream,
    )


def table(headers, rows, stream=None):
    """Display a simple aligned text table."""
    stream = stream if stream is not None else sys.stdout

    headers = [str(header) for header in headers]
    rows = [[str(value) for value in row] for row in rows]

    if not headers:
        return

    if any(len(row) != len(headers) for row in rows):
        raise ValueError("Every table row must match the number of headers.")

    widths = [
        max(
            len(headers[index]),
            max((len(row[index]) for row in rows), default=0),
        )
        for index in range(len(headers))
    ]

    header_line = "  ".join(
        header.ljust(widths[index])
        for index, header in enumerate(headers)
    )

    print(
        colorize(header_line, "cyan", bold=True, stream=stream),
        file=stream,
    )

    separator_line = "  ".join(
        "─" * width for width in widths
    )

    print(
        colorize(separator_line, "gray", stream=stream),
        file=stream,
    )

    for row in rows:
        print(
            "  ".join(
                value.ljust(widths[index])
                for index, value in enumerate(row)
            ),
            file=stream,
        )

