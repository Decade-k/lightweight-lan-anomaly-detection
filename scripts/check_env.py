from __future__ import annotations

import os
import sys
from importlib import util
from importlib.metadata import PackageNotFoundError, version


REQUIRED_PACKAGES = [
    "Flask",
    "scapy",
    "scikit-learn",
    "pandas",
    "numpy",
    "joblib",
    "threadpoolctl",
    "psutil",
]


def in_virtualenv() -> bool:
    return sys.prefix != getattr(sys, "base_prefix", sys.prefix) or bool(os.environ.get("VIRTUAL_ENV"))


def module_status(package_name: str) -> str:
    try:
        pkg_version = version(package_name)
        return f"OK ({pkg_version})"
    except PackageNotFoundError:
        return "MISSING"


def pip_path() -> str:
    pip_spec = util.find_spec("pip")
    if pip_spec is None or pip_spec.origin is None:
        return "NOT FOUND"
    return pip_spec.origin


def main() -> int:
    print("=== Python Environment Check ===")
    print(f"Python executable : {sys.executable}")
    print(f"Python version    : {sys.version.split()[0]}")
    print(f"Python prefix     : {sys.prefix}")
    print(f"pip module path   : {pip_path()}")
    print(f"In virtual env    : {'YES' if in_virtualenv() else 'NO'}")
    print()
    print("=== Dependency Check ===")

    missing = []
    for package in REQUIRED_PACKAGES:
        status = module_status(package)
        print(f"{package:<15} {status}")
        if status == "MISSING":
            missing.append(package)

    print()
    if missing:
        print("Missing packages detected.")
        print("Run: python -m pip install -r requirements.txt")
        return 1

    print("Environment looks ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
