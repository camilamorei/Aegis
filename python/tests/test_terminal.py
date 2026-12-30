"""Tests for Aegis terminal presentation utilities."""

from io import StringIO

import pytest

from aegis.presentation import terminal


class TTYStringIO(StringIO):
    """StringIO stream that behaves like an interactive terminal."""

    def isatty(self):
        return True


def test_supports_color_with_tty():
    assert terminal.supports_color(TTYStringIO()) is True


def test_supports_color_without_tty():
    assert terminal.supports_color(StringIO()) is False


def test_supports_color_respects_no_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "")

    assert terminal.supports_color(TTYStringIO()) is False


def test_supports_color_respects_dumb_terminal(monkeypatch):
    monkeypatch.setenv("TERM", "dumb")

    assert terminal.supports_color(TTYStringIO()) is False


def test_colorize_applies_color():
    stream = TTYStringIO()

    result = terminal.colorize("Aegis", "cyan", stream=stream)

    assert "\033[38;5;116m" in result
    assert "Aegis" in result
    assert result.endswith(terminal.RESET)


def test_colorize_applies_bold():
    stream = TTYStringIO()

    result = terminal.colorize("Aegis", "cyan", bold=True, stream=stream)

    assert result.startswith(terminal.BOLD)


def test_colorize_without_color():
    result = terminal.colorize("Aegis", "cyan", stream=StringIO())

    assert result == "Aegis"


def test_colorize_unknown_color():
    stream = TTYStringIO()

    result = terminal.colorize("Aegis", "unknown", stream=stream)

    assert result == "Aegis"


def test_banner_output():
    stream = StringIO()

    terminal.banner(stream)

    output = stream.getvalue()

    assert "AEGIS" in output
    assert "NETWORK RECONNAISSANCE" in output
    assert "╭" in output
    assert "╰" in output


def test_section_output():
    stream = StringIO()

    terminal.section("TCP Scanner", stream)

    output = stream.getvalue()

    assert "TCP SCANNER" in output
    assert "─" in output


def test_field_alignment_without_color():
    stream = StringIO()

    terminal.field("Target", "127.0.0.1", stream)

    output = stream.getvalue()

    assert output == "  TARGET               127.0.0.1\n"


def test_field_alignment_with_color():
    stream = TTYStringIO()

    terminal.field("Target", "127.0.0.1", stream)

    output = stream.getvalue()
    visible_output = output.replace(
        terminal.COLORS["gray"], ""
    ).replace(terminal.RESET, "")

    assert visible_output == "  TARGET               127.0.0.1\n"


@pytest.mark.parametrize(
    ("level", "symbol"),
    [
        ("success", "✓"),
        ("info", "i"),
        ("warning", "!"),
        ("error", "✗"),
        ("unknown", "i"),
    ],
)
def test_status_levels(level, symbol):
    stream = StringIO()

    terminal.status("Operation completed", level, stream)

    output = stream.getvalue()

    assert f"[{symbol}]" in output
    assert "Operation completed" in output


def test_separator_output():
    stream = StringIO()

    terminal.separator(stream)

    assert "─" * 48 in stream.getvalue()


def test_table_with_rows():
    stream = StringIO()

    terminal.table(
        ["PORT", "STATE", "SERVICE"],
        [
            [22, "OPEN", "SSH"],
            [80, "OPEN", "HTTP"],
        ],
        stream,
    )

    output = stream.getvalue()

    assert "PORT" in output
    assert "STATE" in output
    assert "SERVICE" in output
    assert "SSH" in output
    assert "HTTP" in output


def test_table_without_rows():
    stream = StringIO()

    terminal.table(["PORT", "STATE"], [], stream)

    output = stream.getvalue()

    assert "PORT" in output
    assert "STATE" in output
    assert "─" in output


def test_table_with_empty_headers():
    stream = StringIO()

    terminal.table([], [], stream)

    assert stream.getvalue() == ""


def test_table_rejects_invalid_row_length():
    stream = StringIO()

    with pytest.raises(ValueError, match="Every table row"):
        terminal.table(
            ["PORT", "STATE"],
            [[22]],
            stream,
        )


def test_table_converts_values_to_strings():
    stream = StringIO()

    terminal.table(
        ["PORT", "OPEN"],
        [[22, True]],
        stream,
    )

    output = stream.getvalue()

    assert "22" in output
    assert "True" in output

