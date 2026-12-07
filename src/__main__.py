"""Entry point for `python3 -u -m src`."""

import asyncio
from src.main import main

if __name__ == "__main__":
    asyncio.run(main())
