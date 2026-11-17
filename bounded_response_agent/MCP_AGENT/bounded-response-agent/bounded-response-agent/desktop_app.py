"""Native Windows window and setup for Bounded Response Agent."""

import ctypes
import json
import os
import secrets
import socket
import subprocess
import threading
import time
import tkinter as tk
import urllib.error
import urllib.request
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from desktop_runtime import worker_command

ROOT = Path(__file__).resolve().parent
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def application_home() -> Path:
    home = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "BoundedResponseAgent"
    home.mkdir(parents=True, exist_ok=True)
    return home


def save_settings(home: Path, settings: dict[str, str]) -> None:
    path = home / "desktop-settings.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    temporary.replace(path)


def command(arguments: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
    return subprocess.run(arguments, cwd=ROOT, creationflags=HIDDEN, **kwargs)


def prepare_lab(choice: str, config: str, home: Path) -> str:
    if choice == "Simulator":
        return ""
    if command(["podman", "info"], capture_output=True).returncode:
        command(["podman", "machine", "start"], check=True, capture_output=True)
    if choice == "Existing live lab":
        path = Path(config)
        if not path.is_file():
            raise RuntimeError("Choose the config.json for the running lab.")
        from lab_backend import LabScenario
        from response_logic import ResponseError
        try:
            LabScenario(json.loads(path.read_text(encoding="utf-8"))).identity()
        except (ValueError, KeyError, ResponseError, OSError) as exc:
            raise RuntimeError("The selected configuration does not match an available live lab.") from exc
        return str(path.resolve())
    profile = "enterprise" if choice == "New enterprise lab" else "shipboard"
    if command(["podman", "network", "exists", "bra-shipboard"], capture_output=True).returncode == 0:
        raise RuntimeError("A live lab already exists. Choose its configuration or stop it first.")
    path = home / f"lab-{profile}-{time.strftime('%Y%m%d-%H%M%S')}" / "config.json"
    with (home / "lab-setup.log").open("w", encoding="utf-8") as log:
        command(worker_command("--lab", "start", "--profile", profile, "--config", str(path)),
                check=True, stdout=log, stderr=subprocess.STDOUT)
        command(worker_command("--lab", "seed", "--profile", profile),
                check=True, stdout=log, stderr=subprocess.STDOUT)
    return str(path)


def choose_environment(home: Path) -> str | None:
    window = tk.Tk()
    window.title("Bounded Response Agent")
    window.geometry("600x350")
    window.minsize(540, 330)
    frame = ttk.Frame(window, padding=22)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Bounded Response Agent", font=("Segoe UI", 20, "bold")).pack(anchor="w")
    ttk.Label(frame, text="Choose an environment, then open the application.").pack(anchor="w", pady=(5, 14))
    saved = {}
    try:
        saved = json.loads((home / "desktop-settings.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    choice = tk.StringVar(value="Existing live lab" if saved.get("lab_config") else "Simulator")
    selection = ttk.Combobox(frame, textvariable=choice, state="readonly",
                             values=["Simulator", "Existing live lab", "New shipboard lab", "New enterprise lab"])
    selection.pack(fill="x")
    path = tk.StringVar(value=saved.get("lab_config", ""))
    path_row = ttk.Frame(frame)
    path_row.pack(fill="x", pady=8)
    path_entry = ttk.Entry(path_row, textvariable=path)
    path_entry.pack(side="left", fill="x", expand=True)

    def browse() -> None:
        selected = filedialog.askopenfilename(title="Select the running lab configuration",
                                              filetypes=[("Lab configuration", "*.json")])
        if selected:
            path.set(selected)
            choice.set("Existing live lab")
    ttk.Button(path_row, text="Browse configuration", command=browse).pack(side="left", padx=(8, 0))
    status = tk.StringVar(value="Simulator is ready to use. Live labs require Podman.")
    ttk.Label(frame, textvariable=status, wraplength=550).pack(anchor="w", pady=8)
    ttk.Label(frame, text="Case history is saved on this PC. Enter the model API key inside the app.",
              wraplength=550).pack(anchor="w")
    result: list[str | None] = [None]
    busy = False

    def finish(config: str) -> None:
        result[0] = config
        save_settings(home, {"lab_config": config})
        window.destroy()

    def failed(text: str) -> None:
        nonlocal busy
        busy = False
        status.set(text)
        start.configure(state="normal")
        selection.configure(state="readonly")

    def launch() -> None:
        nonlocal busy
        if busy:
            return
        busy = True
        start.configure(state="disabled")
        selection.configure(state="disabled")
        current, config = choice.get(), path.get()
        status.set("Preparing the environment. First-time lab setup may take a few minutes.")

        def prepare() -> None:
            try:
                resolved = prepare_lab(current, config, home)
                window.after(0, finish, resolved)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                text = str(exc) if isinstance(exc, RuntimeError) else (
                    "Environment setup failed. Check Podman and the lab-setup.log in the app data folder.")
                window.after(0, failed, text)
        threading.Thread(target=prepare, daemon=True).start()

    def stop_lab() -> None:
        nonlocal busy
        if busy or not messagebox.askyesno("Stop live lab", "Stop the lab containers? Saved incident history stays on disk."):
            return
        def stop() -> None:
            try:
                command(worker_command("--lab", "stop"), check=True, capture_output=True)
                window.after(0, failed, "Lab stopped. Choose a new lab or Simulator.")
            except (OSError, subprocess.SubprocessError):
                window.after(0, failed, "The lab could not be stopped. Check Podman.")
        busy = True
        start.configure(state="disabled")
        threading.Thread(target=stop, daemon=True).start()

    def close() -> None:
        if busy:
            messagebox.showinfo("Setup in progress", "Wait for setup to finish before closing this window.")
        else:
            window.destroy()
    buttons = ttk.Frame(frame)
    buttons.pack(fill="x", pady=(15, 0))
    start = ttk.Button(buttons, text="Open application", command=launch)
    start.pack(side="left")
    ttk.Button(buttons, text="Stop live lab", command=stop_lab).pack(side="left", padx=8)
    ttk.Button(buttons, text="Open app data folder", command=lambda: os.startfile(home)).pack(side="right")
    window.protocol("WM_DELETE_WINDOW", close)
    window.mainloop()
    return result[0]


def shutdown(process: subprocess.Popen, url: str, token: str) -> None:
    try:
        request = urllib.request.Request(url + "/api/desktop-close", data=b"{}",
                                         headers={"X-Desktop-Token": token}, method="POST")
        urllib.request.urlopen(request, timeout=3).close()
        process.wait(timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


def main() -> None:
    home = application_home()
    # The local state directory is shared, so allow one desktop controller at a time.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    mutex = kernel.CreateMutexW(None, False, "Local\\BoundedResponseAgentDesktop")
    if not mutex:
        ctypes.windll.user32.MessageBoxW(0, "Could not create the application session.", "Bounded Response Agent", 16)
        return
    if ctypes.get_last_error() == 183:
        kernel.CloseHandle(mutex)
        ctypes.windll.user32.MessageBoxW(0, "Bounded Response Agent is already open.", "Bounded Response Agent", 64)
        return
    process = None
    try:
        config = choose_environment(home)
        if config is None:
            return
        import webview
        webview.settings["ALLOW_DOWNLOADS"] = True
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        token = secrets.token_urlsafe(32)
        env = {**os.environ, "BRA_STATE_DIR": str(home / "state"),
               "BRA_OPERATOR_FILE": str(home / "operators.json"), "BRA_DESKTOP_TOKEN": token,
               "BRA_LAB_CONFIG": config, "BRA_WEB_CASE": ""}
        logs = home / "logs"
        logs.mkdir(exist_ok=True)
        with (logs / "backend.log").open("w", encoding="utf-8") as log:
            process = subprocess.Popen(worker_command("--backend", "--port", str(port)),
                                       env=env, cwd=ROOT, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=subprocess.STDOUT, creationflags=HIDDEN)
        url = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                with urllib.request.urlopen(url + "/api/dashboard", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                if process.poll() is not None:
                    raise RuntimeError("The background service stopped. Check backend.log in the app data folder.")
                time.sleep(0.15)
        else:
            raise RuntimeError("The background service did not become ready.")
        window = webview.create_window("Bounded Response Agent", url, width=1280, height=850,
                                       min_size=(820, 600), background_color="#0a111d")

        def closing() -> bool:
            try:
                request = urllib.request.Request(url + "/api/desktop-status", headers={"X-Desktop-Token": token})
                with urllib.request.urlopen(request, timeout=2) as response:
                    active = json.load(response).get("running")
                if active:
                    answer = ctypes.windll.user32.MessageBoxW(
                        0, "A response is running. Close the app and interrupt it? Review pending actions when reopening.",
                        "Response in progress", 4 | 48 | 256)
                    return answer == 6
            except (OSError, ValueError):
                pass
            return True
        window.events.closing += closing
        webview.start(gui="edgechromium", debug=False, private_mode=True)
    except Exception as exc:
        (home / "desktop-error.log").write_text(str(exc), encoding="utf-8")
        ctypes.windll.user32.MessageBoxW(
            0, f"{exc}\n\nDetails are in {home}.",
            "Bounded Response Agent could not start", 16)
    finally:
        if process is not None and process.poll() is None:
            shutdown(process, url, token)
        kernel.CloseHandle(mutex)


if __name__ == "__main__":
    main()
