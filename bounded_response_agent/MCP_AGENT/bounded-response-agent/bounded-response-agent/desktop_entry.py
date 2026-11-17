"""Entry point for the desktop window and its bundled background services."""

import argparse
import os
import sys


def main() -> None:
    if "--mcp-server" in sys.argv:
        from server import mcp
        mcp.run(transport="stdio")
    elif "--backend" in sys.argv:
        import uvicorn
        from web_console import app
        parser = argparse.ArgumentParser()
        parser.add_argument("--backend", action="store_true")
        parser.add_argument("--port", type=int, required=True)
        args = parser.parse_args()
        service = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port,
                                                log_level="warning", proxy_headers=False))
        app.state.desktop_stop = lambda: setattr(service, "should_exit", True)
        service.run()
    elif "--lab" in sys.argv:
        from lab.stack import main as lab_main
        sys.argv.remove("--lab")
        lab_main()
    else:
        from desktop_app import main as desktop_main
        desktop_main()


if __name__ == "__main__":
    main()
