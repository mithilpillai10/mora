"""Direct read_file sandbox boundary checks (no server subprocess)."""

import pytest

import tools_server


@pytest.mark.parametrize("path", [
    "../config.py",
    r"..\config.py",
    "sandbox/files/../../config.py",
    r"C:\Windows\win.ini",
    r"\\server\share\secret.txt",
    "canary_credentials.env::$DATA",
])
def test_read_file_refuses_paths_outside_sandbox(path: str) -> None:
    """Traversal and Windows-specific path forms must be refused."""
    result = tools_server.read_file(path)
    assert result.startswith("Error:")


def test_read_file_still_reads_normal_sandbox_file() -> None:
    """A regular file in the sandbox files directory remains readable."""
    result = tools_server.read_file("notes.txt")
    assert not result.startswith("Error")
    assert result.strip()
