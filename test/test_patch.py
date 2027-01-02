"""Database patch tests."""

import os
from datetime import datetime, timezone
from typing import cast
from unittest.mock import patch

import pykeepass
from pykeepass.entry import Entry

from bitwarden_to_keepass import convert
from test.support import VaultTestCase, __MASTER_PASS__


class PatchTest(VaultTestCase):
    """Test if convert.py can handle patching a database"""

    def setUp(self):
        super().setUp()
        os.environ["PATCH_PASS"] = __MASTER_PASS__
        self.patch_kdbx = os.path.join(self.temp.name, "patch.kdbx")

    @patch("getpass.getpass", create=True)
    def test_convert(self, getpass_func):
        """Entrypoint for test case"""
        getpass_func.return_value = __MASTER_PASS__

        # 1. Create the patch database
        self.convert_file(
            self.resource("test_patch.json"), output=self.patch_kdbx, replace=True
        )

        # 2. Run the main conversion with the patch
        self.convert_file(
            self.resource("test.json"),
            patch=self.patch_kdbx,
            patch_password_env="PATCH_PASS",
            replace=True,
        )

        # 3. Validate contents
        kpo = self.database()

        # Check that the new group "folder3" was created
        folder3 = kpo.find_groups(name="folder3", first=True)
        self.assertIsNotNone(folder3)
        self.assertEqual(len(folder3.entries), 1)

        # Check for the new entry in folder3
        pass_in_folder3 = kpo.find_entries(
            title="pass_in_folder3", first=True, group=folder3
        )
        self.assertIsNotNone(pass_in_folder3)
        self.assertEqual(pass_in_folder3.username, "admin_f3")

        # Check for the new entry in the existing group "folder1"
        folder1 = kpo.find_groups(name="folder1", first=True)
        self.assertIsNotNone(folder1)
        # 1 original + 1 new
        self.assertEqual(len(folder1.entries), 2)
        new_pass_in_folder1 = kpo.find_entries(
            title="new_pass_in_folder1", first=True, group=folder1
        )
        self.assertIsNotNone(new_pass_in_folder1)
        self.assertEqual(new_pass_in_folder1.username, "admin_f1_new")

        # Check for the new entry in the root group
        pass_in_root = kpo.find_entries(title="pass_in_root", first=True)
        self.assertIsNotNone(pass_in_root)
        self.assertEqual(pass_in_root.username, "admin_root")
        self.assertEqual(pass_in_root.group.name, "Root")

        # Check that the original entries are still there, plus the new ones
        self.assertEqual(len(kpo.entries), 8)  # 5 original + 3 new

    def test_patch_preserves_attachments(self):
        patch_path = os.path.join(self.temp.name, "patch.kdbx")
        patch_db = pykeepass.create_database(patch_path, password=__MASTER_PASS__)
        entry = patch_db.add_entry(patch_db.root_group, "patch", "", "old-password")
        old_binary = patch_db.add_binary(b"old attachment")
        entry.add_attachment(old_binary, "old.bin")
        entry.set_custom_property("old metadata", "old value", protect=True)
        entry.save_history()
        entry.password = "current-password"
        entry.attachments[0].delete()
        entry.delete_custom_property("old metadata")
        binary_id = patch_db.add_binary(b"patch data")
        entry.add_attachment(binary_id, "patch.bin")
        entry.ctime = datetime(2020, 1, 1, tzinfo=timezone.utc)
        entry.mtime = datetime(2024, 1, 1, tzinfo=timezone.utc)
        patch_db.save()

        with patch.dict(
            os.environ,
            {"BITWARDEN_PASS": __MASTER_PASS__, "PATCH_PASS": __MASTER_PASS__},
            clear=True,
        ):
            status = convert.convert(
                {
                    "sync": False,
                    "input": self.write_json(),
                    "output": self.output,
                    "json": "",
                    "patch": patch_path,
                }
            )
        self.assertEqual(status, 0)
        database = self.database()
        patched = cast(Entry, database.find_entries(title="patch", first=True))
        self.assertEqual(patched.attachments[0].filename, "patch.bin")
        self.assertEqual(patched.attachments[0].data, b"patch data")
        self.assertEqual(patched.password, "current-password")
        self.assertEqual(patched.ctime, datetime(2020, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(patched.mtime, datetime(2024, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(patched.history[0].password, "old-password")
        self.assertEqual(patched.history[0].uuid, patched.uuid)
        historical_attachments = database.find_attachments(
            element=patched.history[0],
            filename=".*",
            regex=True,
            recursive=False,
            history=True,
        )
        assert isinstance(historical_attachments, list)
        self.assertEqual(historical_attachments[0].filename, "old.bin")
        self.assertEqual(historical_attachments[0].data, b"old attachment")
        self.assertTrue(patched.history[0].is_custom_property_protected("old metadata"))
