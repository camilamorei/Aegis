import runpy
import unittest

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch


class TestModuleEntrypoints(unittest.TestCase):

    def test_package_entrypoint(self):
        stdout = StringIO()

        with patch("sys.argv", ["aegis", "--help"]):
            with redirect_stdout(stdout):
                with self.assertRaises(SystemExit) as error:
                    runpy.run_module(
                        "aegis",
                        run_name="__main__"
                    )

        self.assertEqual(error.exception.code, 0)
        self.assertIn("usage:", stdout.getvalue())

    def test_main_module_entrypoint(self):
        main_path = (
            Path(__file__).resolve().parents[1]
            / "src"
            / "aegis"
            / "main.py"
        )

        stdout = StringIO()

        with patch("sys.argv", ["main.py", "--help"]):
            with redirect_stdout(stdout):
                with self.assertRaises(SystemExit) as error:
                    runpy.run_path(
                        str(main_path),
                        run_name="__main__"
                    )

        self.assertEqual(error.exception.code, 0)
        self.assertIn("usage:", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
