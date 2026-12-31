import json
from datetime import UTC, datetime
from pathlib import Path

from aegis import __version__


def export_json(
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

    report = {
        "tool": "Aegis",
        "version": __version__,
        "module": module,
        "target": target,
        "generated_at": datetime.now(UTC).isoformat(),
        "total_results": len(results),
        "results": results,
    }

    output_path = Path(output)

    try:
        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with output_path.open(
            "w",
            encoding="utf-8",
        ) as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False,
            )

    except OSError as error:
        raise ValueError(
            f"Unable to export report: {error}"
        ) from error

    return str(output_path)
