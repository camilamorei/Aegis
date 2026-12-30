"""Shared text-processing utilities."""


def clean(value: str) -> str:
    """Remove control characters so external data cannot drive the terminal."""
    printable = (char if char.isprintable() else "?" for char in value)
    return "".join(printable).strip()
