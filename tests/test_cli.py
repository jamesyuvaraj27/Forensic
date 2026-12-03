import subprocess
import sys

import pytest

from wmforensics import __version__
from wmforensics.cli import main


def test_info_lists_modules_and_scope(capsys):
    assert main(["info"]) == 0
    out = capsys.readouterr().out
    assert __version__ in out
    assert "never contacts messaging-platform servers" in out
    assert "parsers" in out and "timeline" in out


def test_no_command_prints_help(capsys):
    assert main([]) == 0
    assert "usage:" in capsys.readouterr().out


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_module_entry_point_runs():
    result = subprocess.run(
        [sys.executable, "-m", "wmforensics", "info"], capture_output=True, text=True
    )
    assert result.returncode == 0
    assert "wmforensics" in result.stdout
