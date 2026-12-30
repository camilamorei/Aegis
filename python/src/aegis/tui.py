"""Terminal dashboard over the same modules the CLI uses."""

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button, DataTable, Footer, Header, Input, OptionList, Static,
)

from aegis.discovery.host_discovery import discover_hosts
from aegis.dns.email_security import analyze_email_security
from aegis.dns.enumeration import enumerate_dns
from aegis.dns.reverse import reverse_lookup
from aegis.dns.subdomain_enum import enumerate_subdomains
from aegis.main import parse_ports
from aegis.recon import run_recon
from aegis.scanner.tcp_scanner import scan_ports
from aegis.services.http_headers import analyze_http, clean
from aegis.services.tls_analyzer import analyze_tls


# Module name -> what to type in the target field.
MODULES = {
    "scan": "IP address, e.g. 127.0.0.1",
    "discover": "IPv4 address or network, e.g. 192.168.0.0/24",
    "dns": "domain, e.g. example.com",
    "reverse": "IP address, e.g. 8.8.8.8",
    "http": "URL, e.g. https://example.com",
    "tls": "hostname, e.g. example.com",
    "email": "domain, e.g. example.com",
    "subdomains": "domain, e.g. example.com",
    "recon": "domain, e.g. example.com",
}

STYLES = {
    "OPEN": "bold green", "OK": "green", "PRESENT": "green",
    "SUCCESS": "green", "ALIVE": "green",
    "FILTERED": "yellow", "WEAK": "yellow",
    "ERROR": "bold red", "INVALID": "red", "MISSING": "red",
    "CLOSED": "dim",
}


def collect(module: str, target: str, ports: str) -> list[dict]:
    """Run one module and return table rows."""
    if module == "scan":
        results = scan_ports(target, *parse_ports(ports or "1-1000"))
        rows = [
            {key: item[key] for key in
             ("port", "state", "service", "version")}
            for item in results
            if len(results) == 1 or item["state"] in ("OPEN", "ERROR")
        ]
        closed = sum(item["state"] == "CLOSED" for item in results)
        filtered = sum(item["state"] == "FILTERED" for item in results)

        return rows or [{
            "result": f"No open ports: {closed} closed, "
                      f"{filtered} filtered."
        }]

    if module == "discover":
        return [{"host": host, "status": "ALIVE"}
                for host in discover_hosts(target)]

    if module == "dns":
        return [
            {"type": record_type, "value": value}
            for record_type, values in enumerate_dns(target).items()
            for value in values
        ]

    if module == "reverse":
        return [{"hostname": name} for name in reverse_lookup(target)]

    functions = {
        "http": analyze_http,
        "tls": analyze_tls,
        "email": analyze_email_security,
        "subdomains": enumerate_subdomains,
        "recon": run_recon,
    }

    return functions[module](target)


def cell(value) -> Text:
    # Text, not markup: banners and headers come from untrusted servers.
    text = clean(str(value if value is not None else ""))
    return Text(text[:120], style=STYLES.get(text, ""))


class AegisApp(App):

    TITLE = "Aegis"
    SUB_TITLE = "Network reconnaissance"
    BINDINGS = [("ctrl+q", "quit", "Quit")]
    CSS = """
    #modules { width: 18; height: 1fr; border: round $primary; }
    #form { height: auto; }
    #target { width: 1fr; }
    #ports { width: 18; }
    #results { height: 1fr; border: round $primary; }
    #message { height: auto; padding: 0 1; color: $text-muted; }
    """

    module = "scan"
    busy = False

    def compose(self) -> ComposeResult:
        yield Header()

        with Horizontal():
            yield OptionList(*MODULES, id="modules")

            with Vertical():
                with Horizontal(id="form"):
                    yield Input(placeholder=MODULES["scan"], id="target")
                    yield Input(placeholder="ports 1-1000", id="ports")
                    yield Button("Run", variant="primary", id="run")

                yield DataTable(id="results", zebra_stripes=True)
                yield Static(
                    "Only test systems you own or are authorized to test.",
                    id="message",
                )

        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#modules", OptionList).highlighted = 0
        self.query_one("#target", Input).focus()

    def on_option_list_option_highlighted(self, event) -> None:
        self.module = str(event.option.prompt)
        self.query_one("#target", Input).placeholder = MODULES[self.module]
        self.query_one("#ports", Input).display = self.module == "scan"

    def on_button_pressed(self) -> None:
        self.start()

    def on_input_submitted(self) -> None:
        self.start()

    def start(self) -> None:
        target = self.query_one("#target", Input).value.strip()

        if self.busy:
            return

        if not target:
            self.say("Type a target first.")
            return

        self.busy = True
        self.query_one("#run", Button).disabled = True
        self.query_one("#results", DataTable).clear(columns=True)
        self.say(f"Running {self.module} on {target}...")
        ports = self.query_one("#ports", Input).value.strip()
        self.run_module(self.module, target, ports)

    @work(thread=True)
    def run_module(self, module: str, target: str, ports: str) -> None:
        try:
            rows = collect(module, target, ports)

        # The dashboard must survive any module failure.
        except Exception as error:
            self.call_from_thread(self.finish, [], f"ERROR: {error}")
            return

        self.call_from_thread(
            self.finish, rows, f"{module} finished: {len(rows)} row(s)."
        )

    def finish(self, rows: list[dict], message: str) -> None:
        table = self.query_one("#results", DataTable)

        if rows:
            columns = list(rows[0])
            table.add_columns(*(name.upper() for name in columns))

            for row in rows:
                table.add_row(*(cell(row.get(name)) for name in columns))

        self.busy = False
        self.query_one("#run", Button).disabled = False
        self.say(message)

    def say(self, message: str) -> None:
        self.query_one("#message", Static).update(Text(clean(message)))
