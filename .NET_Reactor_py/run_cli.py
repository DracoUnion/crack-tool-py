"""
Entry point for running the .NET Reactor Python CLI:

    python run_cli.py <command> [options]
    python run_cli.py help
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from netreactor.cli import main

if __name__ == "__main__":
    sys.exit(main())
