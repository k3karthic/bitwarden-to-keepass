"""Attachment conversion tests."""

import io
import json
import os
import subprocess
import sys
import zipfile
from typing import cast
from unittest.mock import patch

from pykeepass.entry import Entry

from bitwarden_to_keepass import convert
from test.support import ConversionTestCase, VaultTestCase, __MASTER_PASS__


class AttachmentConversionTest(VaultTestCase):

    def test_attachment_opt_in(self):
        path = self.write_zip({"attachments/example/test.bin": b"attachment data"})
        status, warning = self.run_convert(path)
        self.assertEqual(status, 0)
        self.assertIn("--include-attachments", warning)
        self.assertEqual(self.entry().attachments, [])

        status, warning = self.run_convert(path, include=True)
        self.assertEqual(status, 0, warning)
        self.assertNotIn("attachments are not included", warning)
        attachment = self.entry().attachments[0]
        self.assertEqual(attachment.filename, "test.bin")
        self.assertEqual(attachment.data, b"attachment data")

    def test_zip_data_json_bom_and_missing_data(self):
        path = os.path.join(self.temp.name, "input.zip")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(
                "data.json", b"\xef\xbb\xbf" + json.dumps(self.vault).encode()
            )
        self.assertEqual(convert.VaultJsonParser.parse_input_json(path), self.vault)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("other", "data")
        with (
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
            self.assertRaises(SystemExit) as result,
        ):
            convert.VaultJsonParser.parse_input_json(path)
        self.assertEqual(result.exception.code, 1)
        self.assertIn("ZIP export does not contain data.json", stderr.getvalue())

    def test_attachment_metadata_is_preserved_in_json_and_zip(self):
        metadata = [
            {
                "id": "attachment-id",
                "fileName": "test.bin",
                "size": "15",
                "url": "https://example.invalid/attachment",
                "extra": {"available": True},
            }
        ]
        item = self.vault["items"][0]
        item["attachments"] = metadata
        item["fields"].append(
            {
                "name": "BITWARDEN_ATTACHMENTS_METADATA",
                "type": 0,
                "value": "custom value",
            }
        )
        inputs = (
            (self.write_json(), False),
            (
                self.write_zip({"attachments/example/test.bin": b"attachment data"}),
                True,
            ),
        )
        for path, include in inputs:
            with self.subTest(path=path):
                status, warning = self.run_convert(path, include=include)
                self.assertEqual(status, 0, warning)
                self.assertNotIn("$.items[].attachments", warning)
                entry = self.entry()
                value = entry.get_custom_property("BITWARDEN_ATTACHMENTS_METADATA")
                assert value is not None
                self.assertEqual(json.loads(value), metadata)
                self.assertTrue(
                    entry.is_custom_property_protected("BITWARDEN_ATTACHMENTS_METADATA")
                )
                self.assertEqual(
                    entry.get_custom_property("BITWARDEN_ATTACHMENTS_METADATA (1)"),
                    "custom value",
                )
                if include:
                    self.assertEqual(entry.attachments[0].data, b"attachment data")
                else:
                    self.assertEqual(entry.attachments, [])
                    self.assertIn("attachments are not included", warning)

    def test_attachment_omission_notice_does_not_hide_unread_keys(self):
        self.vault["items"][0]["unexpected"] = "value"
        path = self.write_zip({"attachments/example/test.bin": b"attachment data"})
        status, warning = self.run_convert(path)
        self.assertEqual(status, 2)
        self.assertIn("--include-attachments", warning)
        self.assertIn("$.items[].unexpected", warning)

    def test_zip_missing_file_still_warns_when_metadata_is_preserved(self):
        metadata = [{"fileName": "missing.bin", "id": "missing"}]
        self.vault["items"][0]["attachments"] = metadata
        status, warning = self.run_convert(self.write_zip(), include=True)
        self.assertEqual(status, 2)
        self.assertIn("Some ZIP attachments do not match their metadata", warning)
        self.assertNotIn("$.items[].attachments", warning)
        value = self.entry().get_custom_property("BITWARDEN_ATTACHMENTS_METADATA")
        assert value is not None
        self.assertEqual(json.loads(value), metadata)

    def test_cli_attachment_omission_exits_successfully(self):
        path = self.write_zip({"attachments/example/test.bin": b"attachment data"})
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
        self.assertEqual(result.returncode, 0)
        self.assertIn("--include-attachments", result.stderr)
        self.assertEqual(self.entry().attachments, [])

    def test_include_attachments_rejects_json_before_creating_output(self):
        path = self.write_json()
        for input_path in (path, "-"):
            with self.subTest(input_path=input_path):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "bitwarden_to_keepass.convert",
                        "-i",
                        input_path,
                        "-o",
                        self.output,
                        "--include-attachments",
                    ],
                    env={},
                    input=json.dumps(self.vault),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("requires a ZIP input file", result.stderr)
                self.assertFalse(os.path.exists(self.output))

    def test_ambiguous_attachment_is_not_imported(self):
        self.vault["items"].append(dict(self.vault["items"][0]))
        path = self.write_zip({"attachments/example/a": b"one"})
        status, warning = self.run_convert(path, include=True)
        self.assertEqual(status, 2)
        self.assertIn("could not be matched uniquely", warning)
        self.assertEqual(self.entry().attachments, [])

    def test_unmatched_attachment_is_not_imported(self):
        path = self.write_zip({"attachments/unknown/b": b"two"})
        status, warning = self.run_convert(path, include=True)
        self.assertEqual(status, 2)
        self.assertIn("could not be matched uniquely", warning)
        self.assertEqual(self.entry().attachments, [])

    def test_disambiguate_suffixed_directories_with_item_ids(self):
        self.vault["items"] = [
            {
                "name": "example",
                "id": item_id,
                "type": 1,
                "login": {"username": item_id, "password": "password"},
            }
            for item_id in ("first", "second", "third")
        ]
        path = self.write_zip(
            {
                "attachments/example/a": b"one",
                "attachments/example_1/a": b"one",
                "attachments/example_1/b": b"two",
            }
        )
        live_files = {"first": ["a"], "second": ["a", "b"], "third": []}

        def bw_get(command, **kwargs):
            self.assertEqual(kwargs["env"]["BW_SESSION"], "session")
            item_id = command[3]
            self.assertEqual(command[:3], ["bw", "get", "item"])
            self.assertNotIn("--raw", command)
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "id": item_id,
                        "attachments": [
                            {"fileName": name} for name in live_files[item_id]
                        ],
                    }
                ),
            )

        with patch(
            "bitwarden_to_keepass.convert.subprocess.run", side_effect=bw_get
        ) as bw:
            status, warning = self.run_convert(path, include=True, session="session")
        self.assertEqual(status, 0, warning)
        self.assertNotIn("could not be matched", warning)
        self.assertEqual(bw.call_count, 3)
        database = self.database()
        for username, expected in live_files.items():
            entry = cast(Entry, database.find_entries(username=username, first=True))
            self.assertCountEqual([a.filename for a in entry.attachments], expected)
            for attachment in entry.attachments:
                self.assertEqual(
                    attachment.data, b"one" if attachment.filename == "a" else b"two"
                )

    def test_cli_is_not_called_when_attachments_not_requested_or_unambiguous(self):
        self.vault["items"].append(dict(self.vault["items"][0]))
        ambiguous_path = self.write_zip({"attachments/example/a": b"one"})
        with patch("bitwarden_to_keepass.convert.subprocess.run") as bw:
            self.run_convert(ambiguous_path)
            bw.assert_not_called()
        self.vault["items"].pop()
        unambiguous_path = self.write_zip({"attachments/example/a": b"one"})
        with patch("bitwarden_to_keepass.convert.subprocess.run") as bw:
            self.run_convert(unambiguous_path, include=True)
            bw.assert_not_called()

    def test_cli_failure_or_duplicate_metadata_cannot_assign_attachments(self):
        self.vault["items"] = [
            {
                "name": "example",
                "id": item_id,
                "type": 1,
                "login": {"username": item_id},
            }
            for item_id in ("first", "second")
        ]
        path = self.write_zip({"attachments/example/a": b"one"})
        for failure in (False, True):

            def bw_get(command, **kwargs):
                item_id = command[3]
                if failure and item_id == "second":
                    raise subprocess.CalledProcessError(1, command)
                return subprocess.CompletedProcess(
                    command,
                    0,
                    json.dumps({"id": item_id, "attachments": [{"fileName": "a"}]}),
                )

            with (
                self.subTest(failure=failure),
                patch(
                    "bitwarden_to_keepass.convert.subprocess.run", side_effect=bw_get
                ),
            ):
                status, warning = self.run_convert(path, include=True)
                self.assertEqual(status, 2)
                self.assertIn("could not be matched uniquely", warning)
                database = self.database()
                entries = database.entries
                assert entries is not None
                self.assertTrue(all(not entry.attachments for entry in entries))
                if failure:
                    self.assertIn("BW_SESSION", warning)
                    self.assertIn(
                        "item 'second': CalledProcessError (exit status 1)", warning
                    )

    def test_attachment_lookup_exception_reports_safe_diagnostics(self):
        errors = (
            (FileNotFoundError("sensitive path"), "FileNotFoundError"),
            (
                subprocess.CalledProcessError(
                    7, ["bw", "secret"], stderr="sensitive output"
                ),
                "CalledProcessError (exit status 7)",
            ),
            (
                json.JSONDecodeError("invalid", "sensitive document", 0),
                "JSONDecodeError (line 1, column 1)",
            ),
        )
        for error, expected in errors:
            with (
                self.subTest(error=type(error).__name__),
                patch("bitwarden_to_keepass.convert.subprocess.run", side_effect=error),
                patch("sys.stderr", new_callable=io.StringIO) as stderr,
            ):
                result = convert.Bitwarden(None, "password").attachment_filenames(
                    "item-id"
                )
                self.assertIsNone(result)
                self.assertIn(f"item 'item-id': {expected}", stderr.getvalue())
                self.assertNotIn("sensitive", stderr.getvalue())

    def test_unresolved_suffixed_directory_cannot_share_a_resolved_item(self):
        self.vault["items"] = [
            {"name": name, "id": name, "type": 1, "login": {"username": name}}
            for name in ("example", "example_1")
        ]
        path = self.write_zip(
            {"attachments/example/a": b"one", "attachments/example_1/b": b"two"}
        )
        with patch(
            "bitwarden_to_keepass.convert.subprocess.run",
            side_effect=FileNotFoundError,
        ):
            status, warning = self.run_convert(path, include=True)
        self.assertEqual(status, 2)
        self.assertIn("could not be matched uniquely", warning)
        database = self.database()
        entries = database.entries
        assert entries is not None
        self.assertTrue(all(not entry.attachments for entry in entries))


class LiveAttachmentExportTest(ConversionTestCase):
    def setUp(self):
        super().setUp()
        self.json_output = os.path.join(self.temp.name, "output.json")
        self.items = [
            {
                "id": "personal",
                "name": "personal",
                "type": 1,
                "login": {"username": "user"},
                "attachments": [{"fileName": "file.bin"}],
            },
            {
                "id": "shared",
                "name": "shared",
                "type": 1,
                "login": {"username": "other"},
                "attachments": [{"fileName": "shared.bin"}],
            },
        ]
        self.commands = []
        self.zip_path = None

    def run_bw(self, command, **kwargs):
        self.commands.append(command)
        if command[1] == "unlock":
            return subprocess.CompletedProcess(command, 0, "test-session")
        self.assertEqual(kwargs["env"]["BW_SESSION"], "test-session")
        if command[1:3] == ["list", "folders"]:
            return subprocess.CompletedProcess(command, 0, "[]")
        if command[1:3] == ["list", "items"]:
            return subprocess.CompletedProcess(command, 0, json.dumps(self.items))
        if command[1] == "sync":
            return subprocess.CompletedProcess(command, 0, "")
        if command[1] == "export":
            self.assertEqual(command[2:4], ["--format", "zip"])
            self.assertNotIn("--raw", command)
            self.zip_path = command[command.index("--output") + 1]
            zip_item = dict(self.items[0], name="exported name")
            self.write_zip_export(
                self.zip_path,
                {"encrypted": False, "folders": [], "items": [zip_item]},
                {"attachments/exported name/file.bin": b"attachment"},
            )
            return subprocess.CompletedProcess(command, 0, "")
        self.fail(f"Unexpected command: {command}")

    def convert_live(self, include, sync=False):
        with patch(
            "bitwarden_to_keepass.convert.subprocess.run", side_effect=self.run_bw
        ):
            return self.convert_captured(
                None, sync=sync, json=self.json_output, include_attachments=include
            )

    def test_live_zip_import_preserves_other_items_and_warns_about_missing_files(self):
        status, warnings = self.convert_live(include=True, sync=True)
        self.assertEqual(status, 2)
        self.assertIn("Some live vault attachments were not found", warnings)
        self.assertNotIn("$.items[].attachments", warnings)
        commands = [command[1] for command in self.commands]
        self.assertLess(commands.index("sync"), commands.index("export"))
        assert self.zip_path is not None
        self.assertFalse(os.path.exists(self.zip_path))
        database = self.database()
        personal = cast(Entry, database.find_entries(title="personal", first=True))
        shared = cast(Entry, database.find_entries(title="shared", first=True))
        self.assertEqual(personal.attachments[0].data, b"attachment")
        self.assertEqual(shared.attachments, [])
        for entry, item in ((personal, self.items[0]), (shared, self.items[1])):
            value = entry.get_custom_property("BITWARDEN_ATTACHMENTS_METADATA")
            assert value is not None
            self.assertEqual(json.loads(value), item["attachments"])
            self.assertTrue(
                entry.is_custom_property_protected("BITWARDEN_ATTACHMENTS_METADATA")
            )
        with open(self.json_output, encoding="utf-8") as handle:
            self.assertEqual(len(json.load(handle)["items"]), 2)

    def test_live_without_attachments_does_not_export_zip(self):
        _, warnings = self.convert_live(include=False)
        self.assertIn("attachments are not included", warnings)
        self.assertNotIn("export", [command[1] for command in self.commands])

    def test_failed_zip_export_cleans_up_temporary_file(self):
        original_run = self.run_bw

        def fail_export(command, **kwargs):
            if command[1] == "export":
                self.zip_path = command[command.index("--output") + 1]
                with open(self.zip_path, "wb") as handle:
                    handle.write(b"partial")
                raise subprocess.CalledProcessError(1, command)
            return original_run(command, **kwargs)

        with (
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
            patch(
                "bitwarden_to_keepass.convert.subprocess.run", side_effect=fail_export
            ),
            self.assertRaises(SystemExit) as result,
        ):
            convert.convert(
                {
                    "input": None,
                    "output": self.output,
                    "sync": False,
                    "json": "",
                    "include_attachments": True,
                }
            )
        self.assertEqual(result.exception.code, 1)
        self.assertIn("Failed to export", stderr.getvalue())
        assert self.zip_path is not None
        self.assertFalse(os.path.exists(self.zip_path))

    def test_failed_entry_import_cleans_up_temporary_zip(self):
        with (
            patch(
                "bitwarden_to_keepass.convert.KeePassConvert.items_to_entries",
                side_effect=RuntimeError("import failed"),
            ),
            self.assertRaisesRegex(RuntimeError, "import failed"),
        ):
            self.convert_live(include=True)
        assert self.zip_path is not None
        self.assertFalse(os.path.exists(self.zip_path))

    def test_duplicate_zip_ids_do_not_attach_to_live_items(self):
        original_run = self.run_bw

        def duplicate_export(command, **kwargs):
            result = original_run(command, **kwargs)
            if command[1] == "export":
                assert self.zip_path is not None
                first = dict(self.items[0], name="exported name")
                duplicate = dict(first, name="duplicate")
                self.write_zip_export(
                    self.zip_path,
                    {"encrypted": False, "folders": [], "items": [first, duplicate]},
                    {"attachments/exported name/file.bin": b"secret"},
                )
            return result

        with (
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
            patch(
                "bitwarden_to_keepass.convert.subprocess.run",
                side_effect=duplicate_export,
            ),
        ):
            status = convert.convert(
                {
                    "input": None,
                    "output": self.output,
                    "sync": False,
                    "json": "",
                    "include_attachments": True,
                }
            )
        self.assertEqual(status, 2)
        self.assertIn("could not be matched by item ID", stderr.getvalue())
        database = self.database()
        entry = cast(Entry, database.find_entries(title="personal", first=True))
        self.assertEqual(entry.attachments, [])
        assert self.zip_path is not None
        self.assertFalse(os.path.exists(self.zip_path))
