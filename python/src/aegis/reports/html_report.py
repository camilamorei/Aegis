import html
from datetime import UTC, datetime
from pathlib import Path

from aegis import __version__


def export_html(
    module: str,
    target: str,
    results: list,
    output: str,
) -> str:

    if not module or not module.strip():
        raise ValueError("Module cannot be empty.")

    if not target or not target.strip():
        raise ValueError("Target cannot be empty.")

    if not isinstance(results, list):
        raise TypeError("Results must be a list.")

    if not output or not output.strip():
        raise ValueError("Output path cannot be empty.")

    generated_at = datetime.now(UTC).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    columns = list(results[0].keys()) if results else []

    table_headers = "".join(
        f"<th>{html.escape(str(column).replace('_', ' ').title())}</th>"
        for column in columns
    )

    table_rows = ""

    for result in results:
        cells = "".join(
            f"<td>{html.escape(str(result.get(column, '')))}</td>"
            for column in columns
        )

        table_rows += f"<tr>{cells}</tr>"

    if not results:
        table_content = """
        <div class="empty">
            No results found.
        </div>
        """
    else:
        table_content = f"""
        <div class="table-container">
            <table>
                <thead>
                    <tr>{table_headers}</tr>
                </thead>
                <tbody>
                    {table_rows}
                </tbody>
            </table>
        </div>
        """

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Aegis - {html.escape(module.title())} Report</title>

    <style>
        * {{
            box-sizing: border-box;
        }}

        body {{
            margin: 0;
            padding: 40px 20px;
            background: #0b1120;
            color: #e2e8f0;
            font-family: Arial, sans-serif;
        }}

        .container {{
            max-width: 1100px;
            margin: auto;
        }}

        header {{
            margin-bottom: 30px;
        }}

        h1 {{
            color: #38bdf8;
            margin-bottom: 8px;
        }}

        .subtitle {{
            color: #94a3b8;
        }}

        .info {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
        }}

        .card {{
            background: #172033;
            border: 1px solid #263449;
            border-radius: 10px;
            padding: 20px;
        }}

        .card h3 {{
            color: #94a3b8;
            font-size: 13px;
            margin-top: 0;
        }}

        .card p {{
            font-size: 18px;
            font-weight: bold;
            overflow-wrap: anywhere;
        }}

        .results {{
            background: #172033;
            border: 1px solid #263449;
            border-radius: 10px;
            padding: 20px;
        }}

        h2 {{
            margin-top: 0;
            color: #38bdf8;
        }}

        .table-container {{
            overflow-x: auto;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            text-align: left;
        }}

        th, td {{
            padding: 14px;
            border-bottom: 1px solid #263449;
        }}

        th {{
            color: #38bdf8;
            background: #1e293b;
        }}

        tr:hover {{
            background: #1e293b;
        }}

        .empty {{
            padding: 30px;
            text-align: center;
            color: #94a3b8;
        }}

        footer {{
            margin-top: 25px;
            text-align: center;
            color: #64748b;
            font-size: 12px;
        }}
    </style>
</head>

<body>
    <main class="container">

        <header>
            <h1>AEGIS</h1>
            <p class="subtitle">
                Advanced Network Reconnaissance Framework
            </p>
        </header>

        <section class="info">

            <div class="card">
                <h3>MODULE</h3>
                <p>{html.escape(module.upper())}</p>
            </div>

            <div class="card">
                <h3>TARGET</h3>
                <p>{html.escape(target)}</p>
            </div>

            <div class="card">
                <h3>TOTAL RESULTS</h3>
                <p>{len(results)}</p>
            </div>

            <div class="card">
                <h3>GENERATED AT</h3>
                <p>{generated_at}</p>
            </div>

        </section>

        <section class="results">
            <h2>Scan Results</h2>
            {table_content}
        </section>

        <footer>
            Aegis v{__version__} | Generated automatically
        </footer>

    </main>
</body>
</html>
"""

    output_path = Path(output)

    try:
        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path.write_text(
            document,
            encoding="utf-8",
        )

    except OSError as error:
        raise ValueError(
            f"Unable to export HTML report: {error}"
        ) from error

    return str(output_path)
