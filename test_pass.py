import contextlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()
