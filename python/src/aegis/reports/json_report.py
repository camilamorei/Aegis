
import json

from pathlib import Path
from datetime import datetime, timezone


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
        raise ValueError("Results must be a list.")

    if not output or not output.strip():
        raise ValueError("Output path cannot be empty.")

    report = {
        "tool": "Aegis",
        "version": "0.1.0",
        "module": module,
        "target": target,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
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
