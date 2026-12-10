"""CLI entry point for `androiky`, `androiky-cli`, `tiktok-cli`, and `tiktok-sdk` commands."""

from .sdk import main

__all__ = ["main"]

if __name__ == "__main__":
    raise SystemExit(main())
