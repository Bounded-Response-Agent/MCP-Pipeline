# Bounded Response Agent desktop app

Extract the entire Windows ZIP into a folder. Open **Bounded Response Agent.exe**.
Keep **Response Worker.exe** and the **_internal** folder beside it.

Choose **Simulator** for a demonstration without Podman. The main app opens in its own window. On first use, create separate reporter, SOC watch, and service-owner passphrases. Sign in with the appropriate account. SOC takes ownership of a case before configuring the course API key and requesting containment. **Autonomous within approved plan** requests a bounded authorization before making changes. See **CLASS_DEMO.md** for the complete report, response, recovery, and closure walkthrough.

Existing installations retain SOC and OT credentials. Sign in as **soc-watch**, open **Switch incident**, and expand **Add the reporter account** if needed. Sign out to switch roles. Approvals require the signed-in person's own passphrase. Reporters have a separate restricted workspace. An approved response can continue after sign-out within its existing limits; use **Revoke remaining authority** to stop future autonomous steps.

Windows 10/11 x64 and Microsoft Edge WebView2 Runtime are required. The app bundles Python and its dependencies. The API key remains session-only. Model requests require a working gateway connection and a valid key.

For a live exercise, install Podman and choose **New shipboard lab** or **New enterprise lab**. **Existing live lab** lets you browse to an existing config.json. Lab startup and stopping remain scoped to the dedicated exercise containers.

The desktop app saves cases, operator credentials, and conversations under **%LOCALAPPDATA%\BoundedResponseAgent**. **Open app data folder** on the setup screen opens that location. Desktop state is separate from source-folder browser state. Select an existing lab configuration to keep using that lab's saved action and approval records.

Closing the app shuts down its backend and MCP sessions. If an AI response is active, the app asks before closing. Reopen the same case to review an interrupted turn or pending authorization before making further changes. Live lab containers continue until you choose **Stop live lab**.

The app is an unsigned classroom prototype. The distributable contains the Python runtime and third-party libraries and is provided with their license files in the bundled directories. A release for wider distribution should be signed and installed through the organization's approved process.

## Build from source

Use Python 3.12 x64 on Windows. Install requirements-desktop.txt in a virtual environment, then run:

    python -m PyInstaller --noconfirm desktop.spec

The application folder is created under **dist/Bounded Response Agent**. Zip and distribute the entire folder. Start the development version with **python desktop_entry.py**.
