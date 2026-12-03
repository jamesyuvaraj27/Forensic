import importlib
import re

import wmforensics


def test_version_is_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+", wmforensics.__version__)


def test_all_modules_importable_with_docstring():
    for name in wmforensics.MODULES:
        mod = importlib.import_module(f"wmforensics.{name}")
        assert mod.__doc__ and mod.__doc__.strip(), f"{name} needs a module docstring"


def test_module_list_matches_package_dirs():
    from pathlib import Path

    pkg_dir = Path(wmforensics.__file__).parent
    dirs = {p.name for p in pkg_dir.iterdir() if (p / "__init__.py").exists()}
    assert dirs == set(wmforensics.MODULES)
