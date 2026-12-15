"""The local executor must never hang on a test, whatever the test leaves running."""
import os
import time

import pytest

from simtest.executors.local import LocalTarget

pytestmark = pytest.mark.skipif(os.name == "nt", reason="uses sh")


def _target():
    return LocalTarget()


def test_timeout_kills_background_children_holding_stdout():
    # The background sleep keeps stdout open; subprocess.run(timeout=...) would wait for it forever.
    start = time.monotonic()
    res = _target().run("sh", "sleep 60 &\nsleep 60\n", timeout=2)
    assert res.timed_out
    assert time.monotonic() - start < 20


def test_stdin_is_closed_so_prompts_do_not_wait():
    start = time.monotonic()
    res = _target().run("sh", "read answer || exit 3\necho got $answer\n", timeout=30)
    assert res.exit_code == 3
    assert time.monotonic() - start < 10


def test_normal_command_output_and_exit_code():
    res = _target().run("sh", "echo hello\necho oops >&2\nexit 4\n", timeout=30)
    assert (res.exit_code, res.stdout.strip(), res.stderr.strip()) == (4, "hello", "oops")
