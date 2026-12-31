"""Wave3 lane D (2026-12-31): Python CLI surface parity.

The bare-invocation usage block listed only six of the
nine subcommands (import-har, ids and spec-security
were missing), so the Python reference hid commands it
actually implements — the same commands the Go CLI
dispatches. Pin the whole surface: every command in
_COMMANDS appears in the usage block and answers
--help, so adding a command without listing it (or
listing one that does not exist) fails here.
"""
import pytest

from b0la_hunt3r.cli import _COMMANDS, main


def test_usage_lists_every_command(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    for command in _COMMANDS:
        assert f"b0la-hunt3r {command}" in out, (
            f"usage block omits implemented command {command!r}"
        )


def test_every_command_answers_help(capsys):
    for command in _COMMANDS:
        with pytest.raises(SystemExit) as excinfo:
            main([command, "--help"])
        assert excinfo.value.code == 0, command
        out = capsys.readouterr().out
        assert command in out, command


def test_commands_tuple_has_no_duplicates():
    assert len(_COMMANDS) == len(set(_COMMANDS))


def test_module_entry_point_runs():
    """`python -m b0la_hunt3r` reaches the same main()
    as the console script (it used to fail with
    'No module named b0la_hunt3r.__main__')."""
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, "-m", "b0la_hunt3r", "--version"],
        cwd=root, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "B0LA-HUNT3R 0.1.0"
