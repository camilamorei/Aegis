import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from aegis.dns.subdomain_enum import load_wordlist


@pytest.mark.parametrize(
    "error",
    [
        OSError("Permission denied"),
        UnicodeError("Invalid encoding"),
    ],
)
def test_load_wordlist_handles_read_errors(error):
    with tempfile.TemporaryDirectory() as temp_dir:
        filepath = Path(temp_dir) / "wordlist.txt"
        filepath.write_text("www\napi\n", encoding="utf-8")

        with patch(
            "aegis.dns.subdomain_enum.Path.open",
            side_effect=error,
        ):
            with pytest.raises(
                ValueError,
                match="Unable to read wordlist",
            ) as exc_info:
                load_wordlist(str(filepath))

        assert exc_info.value.__cause__ is error
