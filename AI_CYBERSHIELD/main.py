"""Entry point for AI CyberShield (Complete 100% Python Application).

Usage:
    python3 main.py                Launch the responsive Kivy interface
    python3 main.py --check        Verify all backend modules, SQLite v2 & crypto without GUI
    python3 main.py --serve-api    Start optional FastAPI backend (requires fastapi + uvicorn)
"""

from __future__ import annotations

import argparse
import sys

from backend.services.app_context import create_app_context


def run_self_check() -> int:
    ctx = create_app_context(db_path_override=":memory:")
    try:
        print(f"{ctx.config.app_name} v{ctx.config.app_version} (Full Suite — All 8 Modules)")
        print(f"SQLite schema version : {ctx.db.get_schema_version()}")
        print(f"Password hasher       : {ctx.hasher.active_algorithm}")
        print(f"Vault cipher          : {ctx.vault.active_algorithm}")
        print(f"Local LLM ready       : {ctx.assistant.local_llm_available}")
        print(f"Voice status          : {ctx.assistant.get_voice_status()}")
        env = ctx.network.get_local_environment()
        print(f"Network env           : {env.platform_name} | Nmap CLI: {env.nmap_installed}")
        try:
            import kivy  # noqa: F401

            print("Kivy UI available     : True")
        except ImportError:
            print("Kivy UI available     : False (install dependencies from requirements.txt)")
        return 0
    finally:
        ctx.close()


def run_api_server(host: str, port: int) -> int:
    try:
        import uvicorn  # type: ignore

        from backend.api.fastapi_app import create_fastapi_app
    except ImportError as exc:
        print("FastAPI/Uvicorn are optional. Install with: pip install fastapi uvicorn", file=sys.stderr)
        print(f"Import detail: {exc}", file=sys.stderr)
        return 1

    ctx = create_app_context()
    try:
        api = create_fastapi_app(ctx)
        uvicorn.run(api, host=host, port=port)
        return 0
    finally:
        ctx.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI CyberShield — 100% Python Cybersecurity Suite")
    parser.add_argument("--check", action="store_true", help="Run headless self-check across all modules.")
    parser.add_argument("--serve-api", action="store_true", help="Launch optional FastAPI REST backend.")
    parser.add_argument("--host", default="127.0.0.1", help="API bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="API bind port (default: 8000).")
    args = parser.parse_args(argv)

    if args.check:
        return run_self_check()
    if args.serve_api:
        return run_api_server(args.host, args.port)

    try:
        from app.cybershield_app import CyberShieldApp
    except ImportError as exc:
        print(
            "Kivy is not installed in this Python environment.\n"
            "Install dependencies with:\n"
            "    pip install -r requirements.txt\n"
            "Or run the headless check with:\n"
            "    python3 main.py --check",
            file=sys.stderr,
        )
        print(f"Import detail: {exc}", file=sys.stderr)
        return 1

    CyberShieldApp().run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
