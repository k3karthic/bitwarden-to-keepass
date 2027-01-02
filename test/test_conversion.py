"""Feature-focused conversion tests."""

import copy
import json
import os
import unittest
from unittest.mock import patch

import pykeepass

from bitwarden_to_keepass import convert
from test.support import (
    ConversionTestCase,
    VaultTestCase,
    __MASTER_PASS__,
    validate_keepass,
)


class VaultConversionTest(VaultTestCase):
    def test_control_characters_are_removed(self):
        item = self.vault["items"][0]
        self.vault["folders"] = [{"id": "folder-id", "name": "work\x01"}]
        item["folderId"] = "folder-id"
        item["notes"] = "line 1\n\tline\x10 2"
        item["login"]["password"] = "pass\x00word"
        item["fields"] = [{"name": "field\x10", "type": 0, "value": "value\x10"}]

        status, warning = self.run_convert(self.write_json())

        self.assertEqual(status, 2)
        self.assertIn(
            "Removed XML-incompatible control characters from items: example",
            warning,
        )
        self.assertIn(
            "Removed XML-incompatible control characters from folders: work",
            warning,
        )
        self.assertEqual(self.entry().notes, "line 1\n\tline 2")
        self.assertEqual(self.entry().password, "password")
        self.assertEqual(self.entry().group.name, "work")
        self.assertEqual(self.entry().get_custom_property("field"), "value")

    def test_custom_fields_json_and_zip(self):
        for path in (self.write_json(), self.write_zip()):
            with self.subTest(path=path):
                status, warning = self.run_convert(path)
                self.assertEqual(status, 0, warning)
                entry = self.entry()
                self.assertEqual(entry.get_custom_property("text"), "hello")
                self.assertEqual(entry.get_custom_property("secret"), "hidden")
                self.assertTrue(entry.is_custom_property_protected("secret"))
                self.assertEqual(entry.get_custom_property("enabled"), "true")
                self.assertEqual(entry.get_custom_property("text (1)"), "duplicate")
                self.assertEqual(entry.get_custom_property("Password (1)"), "custom")
                self.assertEqual(entry.password, "password")

    def test_preserved_property_collisions_and_unknown_field_values(self):
        item = self.vault["items"][0]
        item["creationDate"] = "2024-01-01T00:00:00Z"
        item["passwordHistory"] = [{"password": "unimportable"}]
        item["fields"].extend(
            [
                {"name": "BITWARDEN_ITEM_TIMESTAMPS", "value": "custom date"},
                {"name": "BITWARDEN_ITEM_TIMESTAMPS (1)", "value": "other date"},
                {"name": "BITWARDEN_PASSWORD_HISTORY_UNIMPORTED", "value": "custom"},
                {"name": "unknown", "type": 99, "value": False},
            ]
        )
        status, warning = self.run_convert(self.write_json())
        self.assertEqual(status, 2)
        self.assertIn("Unknown custom field types", warning)
        entry = self.entry()
        self.assertEqual(entry.get_custom_property("unknown"), "false")
        self.assertTrue(entry.is_custom_property_protected("unknown"))
        self.assertEqual(
            entry.get_custom_property("BITWARDEN_ITEM_TIMESTAMPS"), "custom date"
        )
        self.assertEqual(
            entry.get_custom_property("BITWARDEN_ITEM_TIMESTAMPS (1)"), "other date"
        )
        self.assertIsNone(entry.get_custom_property("BITWARDEN_ITEM_TIMESTAMPS (2)"))
        for name, expected in (
            ("BITWARDEN_PASSWORD_HISTORY_UNIMPORTED (1)", item["passwordHistory"]),
        ):
            value = entry.get_custom_property(name)
            assert value is not None
            self.assertEqual(json.loads(value), expected)
            self.assertTrue(entry.is_custom_property_protected(name))

    def test_nested_folders_with_the_same_name(self):
        names = ["A/Shared", "B/Shared", "A"]
        self.vault["folders"] = [{"id": i, "name": i} for i in names]
        self.vault["items"] = [{"name": i, "type": 2, "folderId": i} for i in names]
        self.run_convert(self.write_json())
        for name in names:
            entry = self.entry(f"{name} - Secure Note")
            self.assertEqual(entry.group.path, name.split("/"))

    def test_property_overwrite_preserves_requested_encoding_and_protection(self):
        db = pykeepass.create_database(self.output, password=__MASTER_PASS__)
        entry = db.add_entry(db.root_group, "entry", "", "")
        write = getattr(convert.KeePassConvert, "_KeePassConvert__set_property")
        write(entry, "property", "old", protect=True)
        write(entry, "property", {"value": "é"}, encode_json=True, protect=False)
        self.assertEqual(entry.get_custom_property("property"), '{"value": "é"}')
        self.assertFalse(entry.is_custom_property_protected("property"))
        self.assertNotIn("property (1)", entry.custom_properties)

    @staticmethod
    def _add_empty_unread_values(vault):
        vault["unused_null"] = None
        vault["unused_array"] = []
        vault["folders"] = [{"id": "folder", "name": "folder", "unused": {}}]
        item = vault["items"][0]
        item.update({"unused_text": "", "unused_object": {}})
        item["fields"].append({"name": "field", "type": 0, "linkedId": ""})
        item["login"].update(
            {
                "unused": None,
                "uris": [{"uri": "https://example.com", "match": None}],
                "fido2Credentials": [{}],
            }
        )

    @staticmethod
    def _add_populated_unread_values(vault):
        item = vault["items"][0]
        item.update(
            {
                "unused_false": False,
                "unused_zero": 0,
                "unused_array": [None],
                "unused_object": {"nested": None},
            }
        )
        item["login"]["unused"] = "value"

    @staticmethod
    def _add_nested_unread_key_and_linked_field(vault):
        vault["items"][0]["login"]["newFeature"] = {"private": "do not print"}
        vault["items"][0]["fields"].append(
            {"name": "linked", "type": 3, "linkedId": 100, "value": None}
        )

    def test_unread_key_values_are_reported_by_content(self):
        cases = (
            (
                "empty values",
                self._add_empty_unread_values,
                0,
                (),
                ("Unread JSON keys", "incomplete"),
            ),
            (
                "populated values",
                self._add_populated_unread_values,
                2,
                (
                    "$.items[].unused_false",
                    "$.items[].unused_zero",
                    "$.items[].unused_array",
                    "$.items[].unused_object",
                    "$.items[].login.unused",
                ),
                (),
            ),
            (
                "nested key and linked field",
                self._add_nested_unread_key_and_linked_field,
                2,
                ("$.items[].login.newFeature",),
                ("do not print",),
            ),
        )
        original_vault = copy.deepcopy(self.vault)
        for index, (name, update_vault, expected_status, paths, absent) in enumerate(
            cases
        ):
            with self.subTest(name=name):
                self.vault = copy.deepcopy(original_vault)
                self.output = os.path.join(self.temp.name, f"unread-{index}.kdbx")
                update_vault(self.vault)
                status, warning = self.run_convert(self.write_json())
                self.assertEqual(status, expected_status)
                for path in paths:
                    self.assertIn(path, warning)
                for text in absent:
                    self.assertNotIn(text, warning)
                if name == "nested key and linked field":
                    self.assertIn("not live links", warning)
                    value = self.entry().get_custom_property("linked")
                    self.assertIsNotNone(value)
                    self.assertEqual(
                        json.loads(value), {"linkedId": 100, "target": "username"}
                    )
                    self.assertTrue(self.entry().is_custom_property_protected("linked"))

    def test_secure_note_does_not_warn(self):
        self.vault["items"] = [{"name": "n", "type": 2, "secureNote": {"type": 0}}]
        status, warning = self.run_convert(self.write_json())
        self.assertEqual(status, 0, warning)

    def test_linked_fields_preserve_non_null_values_and_unknown_ids(self):
        self.vault["items"][0]["fields"] = [
            {"name": "password link", "type": 3, "linkedId": 101, "value": None},
            {"name": "unknown link", "type": 3, "linkedId": 999, "value": ""},
            {"name": "username link", "type": 3, "linkedId": 100, "value": "original"},
        ]
        status, warning = self.run_convert(self.write_json())
        self.assertEqual(status, 2)
        self.assertIn("not live links", warning)
        entry = self.entry()
        for name, expected in (
            ("password link", {"linkedId": 101, "target": "password"}),
            ("unknown link", {"linkedId": 999, "value": ""}),
            (
                "username link",
                {"linkedId": 100, "target": "username", "value": "original"},
            ),
        ):
            with self.subTest(name=name):
                value = entry.get_custom_property(name)
                assert value is not None
                self.assertEqual(json.loads(value), expected)
                self.assertTrue(entry.is_custom_property_protected(name))


class InteractiveTest(ConversionTestCase):
    """Test if convert.py can handle password submitted from stdin"""

    def setUp(self):
        super().setUp()
        os.environ.pop("BITWARDEN_PASS", None)

    @patch("getpass.getpass", create=True)
    def test_convert(self, getpass_func):
        """Entrypoint for test case"""

        getpass_func.return_value = __MASTER_PASS__
        self.convert_file(self.resource("test.json"))
        validate_keepass(self)


class KpPasswordTest(ConversionTestCase):
    """Test if convert.py encrypts the database with KP_PASSWORD when it is set"""

    def setUp(self):
        super().setUp()
        os.environ["KP_PASSWORD"] = "654321"

    def test_convert(self):
        """Entrypoint for test case"""
        self.convert_file(self.resource("test.json"))
        kpo = self.database(password="654321")
        pass1 = kpo.find_entries(title="pass1", first=True)
        self.assertIsNotNone(pass1)

        with self.assertRaises(Exception):
            pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)


class NonInteractiveTest(ConversionTestCase):
    """Test if convert.py can handle password defined in the BITWARDEN_PASS environment variable"""

    def test_convert(self):
        """Entrypoint for test case"""
        self.convert_file(self.resource("test.json"))
        validate_keepass(self)


class StdinTest(ConversionTestCase):
    """Test if convert.py can handle json from stdin"""

    @patch("sys.stdin", create=True)
    def test_convert(self, stdin_mock):
        """Entrypoint for test case"""

        with open(self.resource("test.json"), "r", encoding="utf-8") as f_handle:
            stdin_mock.read.return_value = f_handle.read()
        self.convert_file("-")
        validate_keepass(self)


class StdinSyncFailTest(ConversionTestCase):
    """Test that using --sync with stdin input fails"""

    def test_convert_fails(self):
        """Test that convert() exits when --sync and --input - are used"""
        params = {"sync": True, "input": "-", "output": self.output, "json": ""}
        with self.assertRaises(SystemExit) as cm:
            convert.convert(params)
        self.assertEqual(cm.exception.code, 1)


class DuplicateTest(ConversionTestCase):
    """Test if convert.py can handle multiple entries with the same title and username"""

    def test_convert(self):
        """Entrypoint for test case"""

        self.convert_file(self.resource("test_duplicate.json"))

        # Load KeePass
        kpo = self.database()

        # Validate folder2 group
        folder2 = kpo.find_groups(name="folder2", first=True)
        self.assertIsNotNone(folder2)
        self.assertEqual(len(folder2.entries), 2)

        pass1 = kpo.find_entries(title="pass1", first=True, group=folder2)
        self.assertIsNotNone(pass1)

        pass1_ = kpo.find_entries(title="pass1 (1)", first=True, group=folder2)
        self.assertIsNotNone(pass1_)

        self.assertEqual(pass1_.username, "admin")
        self.assertEqual(pass1_.password, "123458")
        self.assertEqual(pass1_.url, "https://localhost3")


class ExportTest(ConversionTestCase):
    """Test if convert.py can handle password submitted from stdin"""

    def test_convert(self):
        """Entrypoint for test case"""

        json_output = os.path.join(self.temp.name, "export.json")
        self.convert_file(self.resource("test.json"), json=json_output)

        self.assertTrue(os.path.exists(json_output))
        with open(os.path.expanduser(json_output), "r", encoding="utf-8") as f_handle:
            try:
                obj = json.loads(f_handle.read())

                self.assertFalse(obj["encrypted"])
                self.assertEqual(len(obj["folders"]), 2)
                self.assertEqual(len(obj["items"]), 5)
            except json.decoder.JSONDecodeError as err:
                self.fail(err)

        kpo = validate_keepass(self)

        # Validate totp
        totp = kpo.find_entries(title="totp test", first=True)
        self.assertIsNotNone(totp)

        self.assertEqual(totp.username, "username@example.com")
        self.assertEqual(totp.password, "testpasword!")
        self.assertEqual(totp.url, "https://account.proton.me/login")
        self.assertEqual(
            totp.otp,
            "otpauth://totp/totp test:username@example.com?secret=XY7MXDNK5ZEKJT4Y",
        )


class NoFolderTest(ConversionTestCase):
    """Test if convert.py can handle vault wit/h no folders"""

    def test_convert(self):
        """Entrypoint for test case"""

        self.convert_file(self.resource("test_no_folders.json"))

        # Load KeePass
        kpo = self.database()

        pass1 = kpo.find_entries(title="totp test", first=True)
        self.assertIsNotNone(pass1)

        self.assertEqual(pass1.username, "username@example.com")
        self.assertEqual(pass1.password, "testpasword!")
        self.assertEqual(pass1.url, "https://account.proton.me/login")


class TestSSHKeyConversion(unittest.TestCase):
    """Test conversion of Bitwarden SSH key items"""

    def convert_ssh(self, name, notes, *, omit=(), empty=False):
        ssh_key = {
            "privateKey": "PRIVATE_KEY_DATA",
            "publicKey": "PUBLIC_KEY_DATA",
            "keyFingerprint": "FINGERPRINT_DATA",
        }
        if empty:
            ssh_key.clear()
        for key in omit:
            ssh_key.pop(key)
        item = {"name": name, "type": 5, "notes": notes, "sshKey": ssh_key}
        return getattr(convert.KeePassConvert, "_KeePassConvert__item_to_entry")(item)

    def test_full_ssh_key(self):
        """Tests conversion of a standard SSH key item."""
        title, username, password, url, notes, totp = self.convert_ssh(
            "test_ssh", "Initial notes."
        )
        self.assertEqual(title, "test_ssh - SSH Key")
        self.assertEqual(username, "")
        self.assertEqual(password, "PRIVATE_KEY_DATA")
        self.assertEqual(url, "")
        expected_notes = (
            "Initial notes.\nFingerprint: FINGERPRINT_DATA\nPublic Key: PUBLIC_KEY_DATA"
        )
        self.assertEqual(notes, expected_notes)
        self.assertEqual(totp, "")

    def test_ssh_key_no_notes(self):
        """Tests conversion of an SSH key item with no initial notes."""
        title, username, password, url, notes, totp = self.convert_ssh(
            "test_ssh_no_notes", None
        )
        self.assertEqual(title, "test_ssh_no_notes - SSH Key")
        self.assertEqual(password, "PRIVATE_KEY_DATA")
        expected_notes = "Fingerprint: FINGERPRINT_DATA\nPublic Key: PUBLIC_KEY_DATA"
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_missing_public_key(self):
        """Tests conversion of an SSH key item missing a public key."""
        title, username, password, url, notes, totp = self.convert_ssh(
            "test_ssh_no_public", "Some notes.", omit=("publicKey",)
        )
        self.assertEqual(title, "test_ssh_no_public - SSH Key")
        self.assertEqual(password, "PRIVATE_KEY_DATA")
        expected_notes = "Some notes.\nFingerprint: FINGERPRINT_DATA"
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_missing_fingerprint(self):
        """Tests conversion of an SSH key item missing a fingerprint."""
        title, username, password, url, notes, totp = self.convert_ssh(
            "test_ssh_no_fingerprint", "Some notes.", omit=("keyFingerprint",)
        )
        self.assertEqual(title, "test_ssh_no_fingerprint - SSH Key")
        self.assertEqual(password, "PRIVATE_KEY_DATA")
        expected_notes = "Some notes.\nPublic Key: PUBLIC_KEY_DATA"
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_missing_private_key(self):
        """Tests conversion of an SSH key item missing a private key."""
        title, username, password, url, notes, totp = self.convert_ssh(
            "test_ssh_no_private", "Some notes.", omit=("privateKey",)
        )
        self.assertEqual(title, "test_ssh_no_private - SSH Key")
        self.assertEqual(password, "")
        expected_notes = (
            "Some notes.\nFingerprint: FINGERPRINT_DATA\nPublic Key: PUBLIC_KEY_DATA"
        )
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_empty_sshkey_object(self):
        """Tests conversion of an SSH key item with an empty sshKey object."""
        title, username, password, url, notes, totp = self.convert_ssh(
            "test_ssh_empty", "Some notes.", empty=True
        )
        self.assertEqual(title, "test_ssh_empty - SSH Key")
        self.assertEqual(password, "")
        self.assertEqual(notes, "Some notes.")
