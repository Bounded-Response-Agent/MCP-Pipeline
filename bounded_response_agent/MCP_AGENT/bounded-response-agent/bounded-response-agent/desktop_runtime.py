"""Commands shared by source and packaged desktop entry points."""

import sys
from pathlib import Path


def worker_command(mode: str, *arguments: str) -> list[str]:
    """Use the bundled worker when frozen and the current interpreter in source."""
    if getattr(sys, "frozen", False):
        worker = Path(sys.executable).with_name("Response Worker.exe")
        if not worker.is_file():
            raise RuntimeError("Response Worker.exe is missing. Extract the complete application folder.")
        return [str(worker), mode, *arguments]
    return [sys.executable, str(Path(__file__).with_name("desktop_entry.py")), mode, *arguments]
