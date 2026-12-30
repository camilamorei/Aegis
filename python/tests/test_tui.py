import asyncio
from unittest.mock import patch

from textual.widgets import DataTable, Input

from aegis.tui import AegisApp, cell, collect


def port(number, state):
    return {"port": number, "state": state, "service": "UNKNOWN",
            "version": "Unknown", "banner": ""}


@patch("aegis.tui.scan_ports",
       return_value=[port(22, "OPEN"), port(23, "CLOSED")])
def test_scan_rows_hide_closed_ports(mock_scan):
    rows = collect("scan", "127.0.0.1", "22-23")

    mock_scan.assert_called_once_with("127.0.0.1", 22, 23)
    assert [row["port"] for row in rows] == [22]


def test_untrusted_text_is_colored_and_not_interpreted():
    assert cell("OPEN").style == "bold green"
    assert cell("[red]x\x1b").plain == "[red]x?"


def run_app(target):
    async def scenario():
        app = AegisApp()

        async with app.run_test(size=(110, 30)) as pilot:
            app.query_one("#target", Input).value = target
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause()

            table = app.query_one("#results", DataTable)
            return table.row_count, app.busy

    return asyncio.run(scenario())


@patch("aegis.tui.scan_ports", return_value=[port(80, "OPEN")])
def test_enter_runs_the_module_and_fills_the_table(mock_scan):
    assert run_app("127.0.0.1") == (1, False)


@patch("aegis.tui.scan_ports", side_effect=ValueError("bad target"))
def test_a_module_error_does_not_crash_the_app(mock_scan):
    assert run_app("nope") == (0, False)
