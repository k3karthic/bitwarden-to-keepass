"""CLI parser and patch-output validation tests."""

import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from bitwarden_to_keepass import convert
from test.support import VaultTestCase, __MASTER_PASS__


class BuildParserTest(unittest.TestCase):
    def test_explicit_arguments(self):
        args = convert.build_parser().parse_args(
            [
                "--input",
                "vault.json",
                "--output",
                "output.kdbx",
                "-r",
                "True",
                "--json",
                "export.json",
                "--sync",
                "--include-attachments",
                "--patch",
                "patch.kdbx",
                "--patch-password-env",
                "CUSTOM_PATCH_PASS",
            ]
        )

        self.assertEqual(args.input, "vault.json")
        self.assertEqual(args.output, "output.kdbx")
        self.assertIs(args.replace, True)
        self.assertEqual(args.json, "export.json")
        self.assertIs(args.sync, True)
        self.assertIs(args.include_attachments, True)
        self.assertEqual(args.patch, "patch.kdbx")
        self.assertEqual(args.patch_password_env, "CUSTOM_PATCH_PASS")

    def test_defaults(self):
        args = convert.build_parser().parse_args(["--output", "output.kdbx"])

        self.assertIsNone(args.input)
        self.assertEqual(args.output, "output.kdbx")
        self.assertIs(args.replace, False)
        self.assertEqual(args.json, "")
        self.assertIs(args.sync, False)
        self.assertIs(args.include_attachments, False)
        self.assertIsNone(args.patch)
        self.assertEqual(args.patch_password_env, "PATCH_PASS")


class CliExitStatusTest(VaultTestCase):
    def test_cli_exit_status_and_saved_output(self):
        self.vault["items"][0]["unexpected"] = "value"
        path = self.write_json()
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "bitwarden_to_keepass.convert",
                "-i",
                path,
                "-o",
                self.output,
            ],
            env={"BITWARDEN_PASS": __MASTER_PASS__},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("$.items[].unexpected", result.stderr)
        self.assertEqual(self.entry().username, "user")


class PatchOutputValidationTest(unittest.TestCase):
    def test_patch_aliases_are_rejected_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            patch_path = os.path.join(directory, "patch.kdbx")
            with open(patch_path, "wb") as handle:
                handle.write(b"original patch")
            symlink = os.path.join(directory, "symlink.kdbx")
            hardlink = os.path.join(directory, "hardlink.kdbx")
            os.symlink(patch_path, symlink)
            os.link(patch_path, hardlink)
            aliases = (
                patch_path,
                os.path.join(directory, ".", "patch.kdbx"),
                os.path.relpath(patch_path),
                symlink,
                hardlink,
            )
            for output in aliases:
                with (
                    self.subTest(output=output),
                    patch("sys.stderr", new_callable=io.StringIO) as stderr,
                    self.assertRaises(SystemExit) as result,
                ):
                    convert.convert({"patch": patch_path, "output": output})
                self.assertEqual(result.exception.code, 1)
                self.assertIn(
                    "Patch and output must be different files", stderr.getvalue()
                )
                with open(patch_path, "rb") as handle:
                    self.assertEqual(handle.read(), b"original patch")

    def test_same_missing_patch_and_output_is_not_created(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("sys.stderr", new_callable=io.StringIO),
        ):
            path = os.path.join(directory, "missing.kdbx")
            with self.assertRaises(SystemExit) as result:
                convert.convert({"patch": path, "output": path})
            self.assertEqual(result.exception.code, 1)
            self.assertFalse(os.path.exists(path))

    def test_cli_rejects_same_file_before_prompt_with_or_without_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "patch.kdbx")
            with open(path, "wb") as handle:
                handle.write(b"original patch")
            for replace in ([], ["-r", "True"]):
                with self.subTest(replace=replace):
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-m",
                            "bitwarden_to_keepass.convert",
                            "-o",
                            path,
                            "--patch",
                            path,
                            *replace,
                        ],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(
                        "Patch and output must be different files", result.stderr
                    )
                    self.assertNotIn("Replace?", result.stdout)
                    with open(path, "rb") as handle:
                        self.assertEqual(handle.read(), b"original patch")
