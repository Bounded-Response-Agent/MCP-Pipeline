# Build with python -m PyInstaller desktop.spec
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, copy_metadata

root = Path(SPECPATH)
datas = []
for folder in ("web", "data", "lab"):
    for path in (root / folder).rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts:
            datas.append((str(path), str(path.parent.relative_to(root))))
datas += collect_data_files("webview")
datas += copy_metadata("mcp") + copy_metadata("mcp-types")
datas += [(str(root / name), ".") for name in ("LICENSE", "DESKTOP.md", "CLASS_DEMO.md")]

analysis = Analysis(
    [str(root / "desktop_entry.py")],
    pathex=[str(root)],
    binaries=collect_dynamic_libs("webview"),
    datas=datas,
    hiddenimports=[
        "webview.platforms.winforms", "webview.platforms.edgechromium",
        "uvicorn.logging", "uvicorn.loops.auto", "uvicorn.protocols.http.h11_impl",
        "uvicorn.protocols.websockets.auto", "uvicorn.lifespan.on",
        "anyio._backends._asyncio",
    ],
    excludes=["PyQt5", "PyQt6", "PySide2", "PySide6", "webview.platforms.gtk",
              "webview.platforms.cocoa", "webview.platforms.qt", "webview.platforms.android"],
    noarchive=False,
)
pyz = PYZ(analysis.pure)
desktop = EXE(pyz, analysis.scripts, [], exclude_binaries=True, name="Bounded Response Agent",
              debug=False, strip=False, upx=False, console=False)
worker = EXE(pyz, analysis.scripts, [], exclude_binaries=True, name="Response Worker",
             debug=False, strip=False, upx=False, console=True)
app = COLLECT(desktop, worker, analysis.binaries, analysis.datas, strip=False, upx=False,
              name="Bounded Response Agent")
