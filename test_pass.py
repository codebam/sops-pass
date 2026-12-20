import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock


MODULE_PATH = Path(__file__).with_name("pass.py")
SPEC = importlib.util.spec_from_file_location("sops_pass", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
pass_store = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pass_store)


class TestPasswordStoreLoading(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.store_path = os.path.join(self.temp_dir.name, "passwords.yaml")
        sops_file_patcher = mock.patch.object(pass_store, "SOPS_FILE", self.store_path)
        sops_file_patcher.start()
        self.addCleanup(sops_file_patcher.stop)
        env_patcher = mock.patch.dict(os.environ, {}, clear=False)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        os.environ.pop("SOPS_PASS_ALLOW_PLAINTEXT", None)

    def write_store(self, contents):
        Path(self.store_path).write_text(contents, encoding="utf-8")

    def read_store(self):
        return Path(self.store_path).read_text(encoding="utf-8")

    @staticmethod
    def metadata_error(message="sops metadata not found"):
        return subprocess.CalledProcessError(1, ["sops"], stderr=message)

    def test_planted_plaintext_is_refused_by_default(self):
        plaintext = "accounts:\n  email: hunter2\n"
        self.write_store(plaintext)
        stderr = io.StringIO()

        with mock.patch.object(
            pass_store.subprocess, "run", side_effect=self.metadata_error()
        ) as run_mock, contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pass_store.load_passwords()

        self.assertEqual(1, raised.exception.code)
        self.assertIn("SOPS metadata", stderr.getvalue())
        self.assertIn(self.store_path, stderr.getvalue())
        self.assertIn("SOPS_PASS_ALLOW_PLAINTEXT=***", stderr.getvalue())
        self.assertEqual(plaintext, self.read_store())
        run_mock.assert_called_once_with(
            ["sops", "-d", self.store_path],
            capture_output=True,
            text=True,
            check=True,
        )

    def test_plaintext_opt_in_loads_with_loud_warning(self):
        plaintext = "accounts:\n  email: hunter2\n"
        self.write_store(plaintext)
        stderr = io.StringIO()

        with mock.patch.dict(
            os.environ, {"SOPS_PASS_ALLOW_PLAINTEXT": "1"}
        ), mock.patch.object(
            pass_store.subprocess, "run", side_effect=self.metadata_error()
        ), contextlib.redirect_stderr(stderr):
            data = pass_store.load_passwords()

        self.assertEqual({"accounts": {"email": "hunter2"}}, data)
        self.assertIn("WARNING", stderr.getvalue())
        self.assertIn(self.store_path, stderr.getvalue())
        self.assertIn("plaintext", stderr.getvalue().lower())
        self.assertEqual(plaintext, self.read_store())

    def test_valid_encrypted_store_load_and_save_flow_is_unchanged(self):
        self.write_store("encrypted placeholder\n")
        decrypted = "accounts:\n  email: old-secret\n"
        run_results = [
            subprocess.CompletedProcess(
                ["sops", "-d", self.store_path], 0, stdout=decrypted, stderr=""
            ),
            subprocess.CompletedProcess(
                ["sops", "set"], 0, stdout="", stderr=""
            ),
        ]

        with mock.patch.object(
            pass_store.subprocess, "run", side_effect=run_results
        ) as run_mock, mock.patch.object(
            pass_store, "find_sops_config", return_value=None
        ):
            data = pass_store.load_passwords()
            pass_store.save_sops_key(["accounts", "email"], "new-secret")

        self.assertEqual({"accounts": {"email": "old-secret"}}, data)
        self.assertEqual(
            [
                mock.call(
                    ["sops", "-d", self.store_path],
                    capture_output=True,
                    text=True,
                    check=True,
                ),
                mock.call(
                    [
                        "sops",
                        "set",
                        "--value-stdin",
                        self.store_path,
                        '["accounts"]["email"]',
                    ],
                    input='"new-secret"',
                    capture_output=True,
                    text=True,
                    check=True,
                ),
            ],
            run_mock.call_args_list,
        )

    def test_truncated_or_corrupt_metadata_is_refused(self):
        cases = [
            (
                "truncated store without metadata",
                "accounts:\n  email: hunter2\nsops:\n",
                "sops metadata not found",
            ),
            (
                "corrupt sops metadata",
                "accounts:\n  email: hunter2\nsops:\n  mac: truncated\n",
                "failed to validate sops metadata: invalid MAC",
            ),
        ]

        for name, contents, sops_error in cases:
            with self.subTest(name=name):
                self.write_store(contents)
                stderr = io.StringIO()
                with mock.patch.object(
                    pass_store.subprocess,
                    "run",
                    side_effect=self.metadata_error(sops_error),
                ), contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as raised:
                        pass_store.load_passwords()

                self.assertEqual(1, raised.exception.code)
                self.assertTrue(stderr.getvalue())
                self.assertEqual(contents, self.read_store())

    def test_save_does_not_encrypt_plaintext_by_default(self):
        plaintext = "accounts:\n  email: hunter2\n"
        self.write_store(plaintext)
        stderr = io.StringIO()

        with mock.patch.object(
            pass_store.subprocess, "run", side_effect=self.metadata_error()
        ) as run_mock, mock.patch.object(
            pass_store, "find_sops_config", return_value=None
        ), mock.patch.object(
            pass_store, "get_sops_age_recipient", return_value=None
        ), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pass_store.save_sops_key(["accounts", "email"], "new-secret")

        self.assertEqual(1, raised.exception.code)
        self.assertIn(self.store_path, stderr.getvalue())
        self.assertIn("SOPS_PASS_ALLOW_PLAINTEXT=***", stderr.getvalue())
        self.assertEqual(plaintext, self.read_store())
        self.assertEqual(1, run_mock.call_count)

    def test_save_plaintext_fallback_requires_opt_in_and_warns(self):
        plaintext = "accounts:\n  email: hunter2\n"
        self.write_store(plaintext)
        stderr = io.StringIO()
        run_results = [
            self.metadata_error(),
            subprocess.CompletedProcess(["sops", "encrypt"], 0, stdout="", stderr=""),
            subprocess.CompletedProcess(["sops", "set"], 0, stdout="", stderr=""),
        ]

        with mock.patch.dict(
            os.environ, {"SOPS_PASS_ALLOW_PLAINTEXT": "1"}
        ), mock.patch.object(
            pass_store.subprocess, "run", side_effect=run_results
        ) as run_mock, mock.patch.object(
            pass_store, "find_sops_config", return_value=None
        ), mock.patch.object(
            pass_store, "get_sops_age_recipient", return_value=None
        ), contextlib.redirect_stderr(stderr):
            pass_store.save_sops_key(["accounts", "email"], "new-secret")

        self.assertIn("WARNING", stderr.getvalue())
        self.assertIn(self.store_path, stderr.getvalue())
        self.assertEqual(3, run_mock.call_count)
        self.assertEqual(
            ["sops", "encrypt", "--in-place", self.store_path],
            run_mock.call_args_list[1].args[0],
        )

    def test_unset_does_not_encrypt_plaintext_by_default(self):
        plaintext = "accounts:\n  email: hunter2\n"
        self.write_store(plaintext)
        stderr = io.StringIO()

        with mock.patch.object(
            pass_store.subprocess, "run", side_effect=self.metadata_error()
        ) as run_mock, mock.patch.object(
            pass_store, "find_sops_config", return_value=None
        ), mock.patch.object(
            pass_store, "get_sops_age_recipient", return_value=None
        ), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pass_store.unset_sops_key(
                    {"accounts": {"email": "hunter2"}}, ["accounts", "email"]
                )

        self.assertEqual(1, raised.exception.code)
        self.assertIn(self.store_path, stderr.getvalue())
        self.assertIn("SOPS_PASS_ALLOW_PLAINTEXT=***", stderr.getvalue())
        self.assertEqual(plaintext, self.read_store())
        self.assertEqual(1, run_mock.call_count)


class TestEditCommand(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.store_path = self.root / "passwords.yaml"
        self.store_path.write_text("encrypted placeholder\n", encoding="utf-8")
        self.record_path = self.root / "editor-record.json"
        self.alias_path = self.root / "editor-alias"
        self.symlink_target = self.root / "symlink-target"
        self.saved_values = []
        self.real_subprocess_run = subprocess.run
        self.real_isdir = os.path.isdir

        self.editor_path = self.root / "fake_editor.py"
        self.editor_path.write_text(
            """import json
import os
from pathlib import Path
import stat
import sys

path = Path(sys.argv[1])
record = {
    "path": str(path),
    "contents": path.read_text(encoding="utf-8"),
    "dir_mode": stat.S_IMODE(path.parent.stat().st_mode),
    "file_mode": stat.S_IMODE(path.stat().st_mode),
}
Path(os.environ["FAKE_EDITOR_RECORD"]).write_text(
    json.dumps(record), encoding="utf-8"
)
mode = os.environ["FAKE_EDITOR_MODE"]
if mode in {"success", "failure"}:
    os.link(path, os.environ["FAKE_EDITOR_ALIAS"])
    contents = "new-secret" if mode == "success" else "failed-secret"
    path.write_text(contents, encoding="utf-8")
    if mode == "failure":
        raise SystemExit(7)
elif mode == "symlink":
    path.unlink()
    path.symlink_to(os.environ["FAKE_EDITOR_SYMLINK_TARGET"])
""",
            encoding="utf-8",
        )

        env_patcher = mock.patch.dict(os.environ, {}, clear=False)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        sops_file_patcher = mock.patch.object(
            pass_store, "SOPS_FILE", str(self.store_path)
        )
        sops_file_patcher.start()
        self.addCleanup(sops_file_patcher.stop)
        config_patcher = mock.patch.object(
            pass_store, "find_sops_config", return_value=None
        )
        config_patcher.start()
        self.addCleanup(config_patcher.stop)
        tempdir_patcher = mock.patch.object(
            pass_store.tempfile, "tempdir", self.temp_dir.name
        )
        tempdir_patcher.start()
        self.addCleanup(tempdir_patcher.stop)
        isdir_patcher = mock.patch.object(
            pass_store.os.path, "isdir", side_effect=self._isdir
        )
        isdir_patcher.start()
        self.addCleanup(isdir_patcher.stop)
        run_patcher = mock.patch.object(
            pass_store.subprocess, "run", side_effect=self._run_command
        )
        self.run_mock = run_patcher.start()
        self.addCleanup(run_patcher.stop)

    def _isdir(self, path):
        if path == "/dev/shm":
            return False
        return self.real_isdir(path)

    def _run_command(self, command, *args, **kwargs):
        if command[:2] == ["sops", "-d"]:
            return subprocess.CompletedProcess(
                command, 0, stdout="account: old-secret\n", stderr=""
            )
        if command[:2] == ["sops", "set"]:
            self.saved_values.append(json.loads(kwargs["input"]))
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        return self.real_subprocess_run(command, *args, **kwargs)

    def prepare_editor(self, mode):
        os.environ.update(
            {
                "EDITOR": shlex.join([sys.executable, str(self.editor_path)]),
                "FAKE_EDITOR_MODE": mode,
                "FAKE_EDITOR_RECORD": str(self.record_path),
                "FAKE_EDITOR_ALIAS": str(self.alias_path),
                "FAKE_EDITOR_SYMLINK_TARGET": str(self.symlink_target),
            }
        )

    def read_editor_record(self):
        return json.loads(self.record_path.read_text(encoding="utf-8"))

    def assert_zeroed_alias(self, expected_contents):
        observed = self.alias_path.read_bytes()
        self.assertEqual(len(expected_contents.encode("utf-8")), len(observed))
        self.assertEqual(b"\0" * len(observed), observed)

    def test_success_uses_private_file_and_zeroes_before_unlink(self):
        self.prepare_editor("success")
        stdout = io.StringIO()

        with contextlib.redirect_stdout(stdout):
            pass_store.edit_command("account")

        record = self.read_editor_record()
        temp_path = Path(record["path"])
        self.assertEqual("old-secret", record["contents"])
        self.assertEqual(0o700, record["dir_mode"])
        self.assertEqual(0o600, record["file_mode"])
        self.assertNotEqual(self.root, temp_path.parent)
        self.assertEqual(["new-secret"], self.saved_values)
        self.assertIn("Updated account", stdout.getvalue())
        self.assertFalse(os.path.lexists(temp_path))
        self.assertFalse(temp_path.parent.exists())
        self.assert_zeroed_alias("new-secret")

    def test_editor_failure_still_zeroes_and_unlinks_before_error(self):
        self.prepare_editor("failure")
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pass_store.edit_command("account")

        self.assertEqual(1, raised.exception.code)
        self.assertIn("status 7", stderr.getvalue())
        self.assertEqual([], self.saved_values)
        temp_path = Path(self.read_editor_record()["path"])
        self.assertFalse(os.path.lexists(temp_path))
        self.assertFalse(temp_path.parent.exists())
        self.assert_zeroed_alias("failed-secret")

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires O_NOFOLLOW")
    def test_reopen_refuses_symlink_planted_by_editor(self):
        self.symlink_target.write_text("must-not-be-read", encoding="utf-8")
        self.prepare_editor("symlink")
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                pass_store.edit_command("account")

        self.assertEqual(1, raised.exception.code)
        self.assertIn("temporary", stderr.getvalue().lower())
        self.assertEqual([], self.saved_values)
        self.assertEqual(
            "must-not-be-read", self.symlink_target.read_text(encoding="utf-8")
        )
        temp_path = Path(self.read_editor_record()["path"])
        self.assertFalse(os.path.lexists(temp_path))
        self.assertFalse(temp_path.parent.exists())


class TestClipboard(unittest.TestCase):
    class ManualTimer:
        def __init__(self, interval, function, args=None, kwargs=None):
            self.interval = interval
            self.function = function
            self.args = args or ()
            self.kwargs = kwargs or {}
            self.daemon = False
            self.started = False

        def start(self):
            self.started = True

        def fire(self):
            if not self.started:
                raise AssertionError("timer callback ran before the timer was started")
            self.function(*self.args, **self.kwargs)

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.clipboard_path = self.root / "clipboard"
        self.events_path = self.root / "events"
        self.timers = []

        tool = f"""#!{sys.executable}
import os
from pathlib import Path
import sys

root = Path(os.environ["FAKE_CLIPBOARD_ROOT"])
clipboard = root / "clipboard"
events = root / "events"
name = Path(sys.argv[0]).name
if name == "wl-copy":
    if "--clear" in sys.argv[1:]:
        if os.environ.get("FAKE_WL_COPY_CLEAR_FAIL") == "1":
            raise SystemExit(7)
        clipboard.write_bytes(b"")
        with events.open("a", encoding="utf-8") as stream:
            stream.write("clear\\n")
    else:
        clipboard.write_bytes(sys.stdin.buffer.read())
        with events.open("a", encoding="utf-8") as stream:
            stream.write("copy\\n")
elif name == "wl-paste":
    with events.open("a", encoding="utf-8") as stream:
        stream.write("paste\\n")
    if os.environ.get("FAKE_WL_PASTE_FAIL") == "1":
        raise SystemExit(8)
    sys.stdout.buffer.write(clipboard.read_bytes() if clipboard.exists() else b"")
"""
        for name in ("wl-copy", "wl-paste"):
            path = self.bin_dir / name
            path.write_text(tool, encoding="utf-8")
            path.chmod(0o755)

        env_patcher = mock.patch.dict(
            os.environ,
            {
                "FAKE_CLIPBOARD_ROOT": str(self.root),
                "PATH": str(self.bin_dir),
            },
            clear=False,
        )
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        os.environ.pop("FAKE_WL_COPY_CLEAR_FAIL", None)
        os.environ.pop("FAKE_WL_PASTE_FAIL", None)
        threading_patcher = mock.patch.object(
            pass_store,
            "threading",
            SimpleNamespace(Timer=self.timer_factory),
            create=True,
        )
        threading_patcher.start()
        self.addCleanup(threading_patcher.stop)

    def timer_factory(self, interval, function, args=None, kwargs=None):
        timer = self.ManualTimer(interval, function, args, kwargs)
        self.timers.append(timer)
        return timer

    def copy(self, text="hunter2\nignored-second-line"):
        stdout = io.StringIO()
        with mock.patch.object(
            pass_store,
            "CLIPBOARD_CLEAR_DELAY_SECONDS",
            0.05,
            create=True,
        ), contextlib.redirect_stdout(stdout):
            result = pass_store.copy_to_clipboard(text)
        self.assertTrue(result)
        self.assertIn("Copied first line", stdout.getvalue())
        self.assertEqual(b"hunter2", self.clipboard_path.read_bytes())

    def events(self):
        if not self.events_path.exists():
            return []
        return self.events_path.read_text(encoding="utf-8").splitlines()

    def test_default_clear_delay_is_30_seconds(self):
        self.assertEqual(30, pass_store.CLIPBOARD_CLEAR_DELAY_SECONDS)

    def test_clear_fires_after_shortened_delay_when_content_is_unchanged(self):
        self.copy()

        self.assertEqual(1, len(self.timers))
        timer = self.timers[0]
        self.assertEqual(0.05, timer.interval)
        self.assertTrue(timer.started)
        self.assertEqual(32, len(timer.args[0]))
        self.assertNotIn(b"hunter2", timer.args[0])
        self.assertEqual(["copy"], self.events())

        timer.fire()

        self.assertEqual(["copy", "paste", "clear"], self.events())
        self.assertEqual(b"", self.clipboard_path.read_bytes())

    def test_real_timer_clears_after_shortened_delay(self):
        stdout = io.StringIO()
        with mock.patch.object(
            pass_store,
            "threading",
            threading,
        ), mock.patch.object(
            pass_store,
            "CLIPBOARD_CLEAR_DELAY_SECONDS",
            0.05,
        ), contextlib.redirect_stdout(stdout):
            result = pass_store.copy_to_clipboard("hunter2")

        self.assertTrue(result)
        deadline = time.monotonic() + 2
        while self.events() != ["copy", "paste", "clear"] and time.monotonic() < deadline:
            time.sleep(0.01)

        self.assertEqual(["copy", "paste", "clear"], self.events())
        self.assertEqual(b"", self.clipboard_path.read_bytes())

    def test_clear_does_not_fire_when_clipboard_content_changed(self):
        self.copy()
        self.clipboard_path.write_bytes(b"copied elsewhere")

        self.assertEqual(1, len(self.timers))
        self.timers[0].fire()

        self.assertEqual(["copy", "paste"], self.events())
        self.assertEqual(b"copied elsewhere", self.clipboard_path.read_bytes())

    def test_missing_wl_paste_warns_without_breaking_copy(self):
        self.copy()
        (self.bin_dir / "wl-paste").unlink()
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            self.timers[0].fire()

        self.assertIn("Warning", stderr.getvalue())
        self.assertIn("wl-paste", stderr.getvalue())
        self.assertNotIn("hunter2", stderr.getvalue())
        self.assertEqual(["copy"], self.events())
        self.assertEqual(b"hunter2", self.clipboard_path.read_bytes())

    def test_wl_paste_failure_warns_without_breaking_copy(self):
        self.copy()
        os.environ["FAKE_WL_PASTE_FAIL"] = "1"
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            self.timers[0].fire()

        self.assertIn("Warning", stderr.getvalue())
        self.assertIn("wl-paste", stderr.getvalue())
        self.assertNotIn("hunter2", stderr.getvalue())
        self.assertEqual(["copy", "paste"], self.events())
        self.assertEqual(b"hunter2", self.clipboard_path.read_bytes())

    def test_wl_copy_clear_failure_warns_without_breaking_copy(self):
        self.copy()
        os.environ["FAKE_WL_COPY_CLEAR_FAIL"] = "1"
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            self.timers[0].fire()

        self.assertIn("Warning", stderr.getvalue())
        self.assertIn("wl-copy", stderr.getvalue())
        self.assertNotIn("hunter2", stderr.getvalue())
        self.assertEqual(["copy", "paste"], self.events())
        self.assertEqual(b"hunter2", self.clipboard_path.read_bytes())

    def test_missing_wl_copy_warns_without_breaking_copy(self):
        self.copy()
        (self.bin_dir / "wl-copy").unlink()
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            self.timers[0].fire()

        self.assertIn("Warning", stderr.getvalue())
        self.assertIn("wl-copy", stderr.getvalue())
        self.assertNotIn("hunter2", stderr.getvalue())
        self.assertEqual(["copy", "paste"], self.events())
        self.assertEqual(b"hunter2", self.clipboard_path.read_bytes())


if __name__ == "__main__":
    unittest.main()
