#!/usr/bin/env python3
"""Unit test for convert.py"""

# -*- coding: utf-8 -*-

##
# Imports
##

import json
import os
import io
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from typing import cast
from unittest.mock import patch

import pykeepass
from pykeepass.entry import Entry

from bitwarden_to_keepass import convert

##
# Globals
##

__MASTER_PASS__ = "123456"


##
# Functions
##


def validate_keepass(self):
    """Validate if the KeePass database has all the necessary entries"""

    # Load KeePass
    kpo = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)

    # Validate folder1 group
    folder1 = kpo.find_groups(name="folder1", first=True)
    self.assertIsNotNone(folder1)
    self.assertEqual(len(folder1.entries), 1)

    pass1 = kpo.find_entries(title="pass1", first=True, group=folder1)
    self.assertIsNotNone(pass1)

    self.assertEqual(pass1.username, "admin")
    self.assertEqual(pass1.password, "123456")
    self.assertEqual(pass1.url, "https://localhost")

    # Validate folder2 group
    folder2 = kpo.find_groups(name="folder2", first=True)
    self.assertIsNotNone(folder2)
    self.assertEqual(len(folder2.entries), 2)

    pass1 = kpo.find_entries(title="pass1", first=True, group=folder2)
    self.assertIsNotNone(pass1)

    self.assertEqual(pass1.username, "admin")
    self.assertEqual(pass1.password, "123457")
    self.assertEqual(pass1.url, "https://localhost2")

    pass2 = kpo.find_entries(title="pass2", first=True, group=folder2)
    self.assertIsNotNone(pass2)

    self.assertEqual(pass2.username, "admin2")
    self.assertEqual(pass2.password, "123458")
    self.assertEqual(pass2.url, "https://localhost3")

    return kpo


##
# Tests
##


class InteractiveTest(unittest.TestCase):
    """Test if convert.py can handle password submitted from stdin"""

    def setUp(self):
        os.environ.pop("BITWARDEN_PASS", None)
        os.environ.pop("BW_PASSWORD", None)
        os.environ.pop("BW_EMAIL", None)

        _, output = tempfile.mkstemp()
        self.output = output

    @patch("getpass.getpass", create=True)
    def test_convert(self, getpass_func):
        """Entrypoint for test case"""

        input_file = os.path.join(os.path.dirname(__file__), "resources", "test.json")
        getpass_func.return_value = __MASTER_PASS__

        convert.convert(
            {"sync": False, "input": input_file, "output": self.output, "json": ""}
        )

        validate_keepass(self)

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class KpPasswordTest(unittest.TestCase):
    """Test if convert.py encrypts the database with KP_PASSWORD when it is set"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__
        os.environ["KP_PASSWORD"] = "654321"

        _, output = tempfile.mkstemp()
        self.output = output

    def test_convert(self):
        """Entrypoint for test case"""

        input_file = os.path.join(os.path.dirname(__file__), "resources", "test.json")

        convert.convert(
            {"sync": False, "input": input_file, "output": self.output, "json": ""}
        )

        kpo = pykeepass.PyKeePass(self.output, password="654321")
        pass1 = kpo.find_entries(title="pass1", first=True)
        self.assertIsNotNone(pass1)

        with self.assertRaises(Exception):
            pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)

    def tearDown(self):
        os.environ.pop("KP_PASSWORD", None)
        if os.path.exists(self.output):
            os.unlink(self.output)


class NonInteractiveTest(unittest.TestCase):
    """Test if convert.py can handle password defined in the BITWARDEN_PASS environment variable"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__

        _, output = tempfile.mkstemp()
        self.output = output

    def test_convert(self):
        """Entrypoint for test case"""

        input_file = os.path.join(os.path.dirname(__file__), "resources", "test.json")

        convert.convert(
            {"sync": False, "input": input_file, "output": self.output, "json": ""}
        )

        validate_keepass(self)

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class StdinTest(unittest.TestCase):
    """Test if convert.py can handle json from stdin"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__

        _, output = tempfile.mkstemp()
        self.output = output

    @patch("sys.stdin", create=True)
    def test_convert(self, stdin_mock):
        """Entrypoint for test case"""

        input_file = os.path.join(os.path.dirname(__file__), "resources", "test.json")
        with open(input_file, "r", encoding="utf-8") as f_handle:
            stdin_mock.read.return_value = f_handle.read()

        convert.convert(
            {"sync": False, "input": "-", "output": self.output, "json": ""}
        )

        validate_keepass(self)

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class StdinSyncFailTest(unittest.TestCase):
    """Test that using --sync with stdin input fails"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__
        _, self.output = tempfile.mkstemp()

    def test_convert_fails(self):
        """Test that convert() exits when --sync and --input - are used"""
        params = {"sync": True, "input": "-", "output": self.output, "json": ""}
        with self.assertRaises(SystemExit) as cm:
            convert.convert(params)
        self.assertEqual(cm.exception.code, 1)

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class DuplicateTest(unittest.TestCase):
    """Test if convert.py can handle multiple entries with the same title and username"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__

        _, output = tempfile.mkstemp()
        self.output = output

    def test_convert(self):
        """Entrypoint for test case"""

        input_file = os.path.join(
            os.path.dirname(__file__), "resources", "test_duplicate.json"
        )

        convert.convert(
            {"sync": False, "input": input_file, "output": self.output, "json": ""}
        )

        # Load KeePass
        kpo = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)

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

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class ExportTest(unittest.TestCase):
    """Test if convert.py can handle password submitted from stdin"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__

        _, output = tempfile.mkstemp()
        self.output = output

    def test_convert(self):
        """Entrypoint for test case"""

        input_file = os.path.join(os.path.dirname(__file__), "resources", "test.json")
        _, json_output = tempfile.mkstemp()

        convert.convert(
            {
                "sync": False,
                "input": input_file,
                "output": self.output,
                "json": json_output,
            }
        )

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

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class NoFolderTest(unittest.TestCase):
    """Test if convert.py can handle vault with no folders"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__

        _, output = tempfile.mkstemp()
        self.output = output

    def test_convert(self):
        """Entrypoint for test case"""

        input_file = os.path.join(
            os.path.dirname(__file__), "resources", "test_no_folders.json"
        )

        convert.convert(
            {"sync": False, "input": input_file, "output": self.output, "json": ""}
        )

        # Load KeePass
        kpo = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)

        pass1 = kpo.find_entries(title="totp test", first=True)
        self.assertIsNotNone(pass1)

        self.assertEqual(pass1.username, "username@example.com")
        self.assertEqual(pass1.password, "testpasword!")
        self.assertEqual(pass1.url, "https://account.proton.me/login")

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class PasskeyTest(unittest.TestCase):
    """Test if Bitwarden passkeys are imported as KeePassXC attributes"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__

        _, output = tempfile.mkstemp()
        self.output = output

    def test_convert(self):
        """Entrypoint for test case"""

        input_file = os.path.join(
            os.path.dirname(__file__), "resources", "test_passkey.json"
        )

        convert.convert(
            {"sync": False, "input": input_file, "output": self.output, "json": ""}
        )

        kpo = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
        entry = kpo.find_entries(title="webauthn.io", first=True)
        self.assertIsNotNone(entry)

        self.assertIn("Passkey", entry.tags)
        self.assertEqual(
            entry.get_custom_property("KPEX_PASSKEY_CREDENTIAL_ID"),
            "o-FfiyfBQq6Qz6YVrYeFTw",
        )
        self.assertTrue(
            entry.is_custom_property_protected("KPEX_PASSKEY_CREDENTIAL_ID")
        )
        self.assertEqual(
            entry.get_custom_property("KPEX_PASSKEY_USERNAME"), "KPXC_BITWARDEN"
        )
        self.assertEqual(
            entry.get_custom_property("KPEX_PASSKEY_RELYING_PARTY"), "webauthn.io"
        )
        self.assertEqual(
            entry.get_custom_property("KPEX_PASSKEY_USER_HANDLE"),
            "aTFtdmFnOHYtS2dxVEJ0by1rSFpLWGg0enlTVC1iUVJReDZ5czJXa3c2aw",
        )
        self.assertTrue(entry.is_custom_property_protected("KPEX_PASSKEY_USER_HANDLE"))

        private_key_pem = entry.get_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM")
        self.assertTrue(private_key_pem.startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(private_key_pem.endswith("-----END PRIVATE KEY-----"))
        self.assertIn(
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmr4GQQjerojF",
            private_key_pem,
        )
        self.assertTrue(
            entry.is_custom_property_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM")
        )

        for title, credential_id, username in (
            ("webauthn.io (1)", "tML2To8rSxmmER2JBhKnfA", "KPXC_BITWARDEN_B64_COLON"),
            ("webauthn.io (2)", "L4elEJweRnG_nkvj0gr2ZQ", "KPXC_BITWARDEN_B64_DOT"),
        ):
            with self.subTest(title=title):
                passkey_entry = kpo.find_entries(title=title, first=True)
                self.assertIsNotNone(passkey_entry)
                assert passkey_entry is not None
                self.assertIn("Passkey", passkey_entry.tags)
                self.assertEqual(
                    passkey_entry.get_custom_property("KPEX_PASSKEY_CREDENTIAL_ID"),
                    credential_id,
                )
                self.assertEqual(
                    passkey_entry.get_custom_property("KPEX_PASSKEY_USERNAME"),
                    username,
                )
                self.assertEqual(
                    passkey_entry.get_custom_property("KPEX_PASSKEY_USER_HANDLE"),
                    "aTFtdmFnOHYtS2dxVEJ0by1rSFpLWGg0enlTVC1iUVJReDZ5czJXa3c2aw",
                )
                passkey_private_key_pem = passkey_entry.get_custom_property(
                    "KPEX_PASSKEY_PRIVATE_KEY_PEM"
                )
                self.assertTrue(
                    passkey_private_key_pem.startswith("-----BEGIN PRIVATE KEY-----")
                )
                self.assertEqual(passkey_private_key_pem, private_key_pem)

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)


class PasskeyMetadataTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = os.path.join(self.temp.name, "output.kdbx")
        self.input = os.path.join(self.temp.name, "input.json")

    def convert_passkeys(self, passkeys):
        vault = {
            "encrypted": False,
            "folders": [],
            "items": [
                {
                    "name": "example",
                    "type": 1,
                    "login": {"fido2Credentials": passkeys},
                }
            ],
        }
        with open(self.input, "w", encoding="utf-8") as handle:
            json.dump(vault, handle)
        with (
            patch.dict(os.environ, {"BITWARDEN_PASS": __MASTER_PASS__}, clear=True),
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            status = convert.convert(
                {"sync": False, "input": self.input, "output": self.output, "json": ""}
            )
        return status, stderr.getvalue()

    def entry(self, title):
        return cast(
            Entry,
            pykeepass.PyKeePass(self.output, password=__MASTER_PASS__).find_entries(
                title=title, first=True
            ),
        )

    def test_metadata_preserved_per_passkey_and_counter_warning(self):
        base = {
            "credentialId": "a3e15f8b-27c1-42ae-90cf-a615ad87854f",
            "keyValue": "a2V5",
            "rpId": "example.com",
            "userName": "username",
        }
        metadata = {
            "counter": 5,
            "keyAlgorithm": "ECDSA",
            "keyCurve": "P-256",
            "keyType": "public-key",
            "discoverable": False,
            "rpName": "Example",
            "creationDate": "2024-01-01",
            "userDisplayName": "Display Name",
            "futureField": {"nested": [None, 42]},
        }
        second_metadata = {"counter": 0, "discoverable": True, "rpName": None}
        status, warnings = self.convert_passkeys(
            [base | metadata, base | second_metadata]
        )
        self.assertEqual(status, 2)
        self.assertIn(
            "Passkey 1 in entry 'example' (item 1, rpId 'example.com')", warnings
        )
        self.assertIn("nonzero counter is stored as metadata", warnings)
        self.assertNotIn("Debug:", warnings)
        self.assertNotIn("$.items[].login.fido2Credentials[]", warnings)
        for title, expected in (
            ("example", metadata),
            ("example (1)", second_metadata),
        ):
            entry = self.entry(title)
            self.assertIn("Passkey", entry.tags)
            for key, original in expected.items():
                with self.subTest(title=title, key=key):
                    property_name = "BITWARDEN_PASSKEY_" + key
                    value = entry.get_custom_property(property_name)
                    assert value is not None
                    self.assertEqual(json.loads(value), original)
                    self.assertTrue(entry.is_custom_property_protected(property_name))
            self.assertEqual(
                entry.get_custom_property("KPEX_PASSKEY_USERNAME"), "username"
            )

    def test_incomplete_passkey_retains_original_data_and_warns(self):
        passkey = {"rpId": "example.com", "userName": "name", "counter": 0}
        status, warnings = self.convert_passkeys([passkey])
        self.assertEqual(status, 2)
        self.assertIn(
            "Passkey 1 in entry 'example' (item 1, rpId 'example.com')", warnings
        )
        self.assertIn("incomplete passkey (missing: keyValue, credentialId)", warnings)
        entry = self.entry("example")
        for key, original in passkey.items():
            property_name = "BITWARDEN_PASSKEY_" + key
            value = entry.get_custom_property(property_name)
            assert value is not None
            self.assertEqual(json.loads(value), original)
            self.assertTrue(entry.is_custom_property_protected(property_name))
        self.assertNotIn("Passkey", entry.tags)

    def test_zero_counter_does_not_trigger_data_loss_warning(self):
        passkey = {
            "credentialId": "a3e15f8b-27c1-42ae-90cf-a615ad87854f",
            "keyValue": "a2V5",
            "rpId": "example.com",
        }
        for counter in (0, "0"):
            with self.subTest(counter=counter):
                status, warnings = self.convert_passkeys(
                    [passkey | {"counter": counter}]
                )
                self.assertEqual(status, 0)
                self.assertNotIn("Unread JSON keys", warnings)
                self.assertNotIn("nonzero counter", warnings)
                value = self.entry("example").get_custom_property(
                    "BITWARDEN_PASSKEY_counter"
                )
                assert value is not None
                self.assertEqual(json.loads(value), counter)

    def test_warnings_identify_each_affected_passkey(self):
        complete = {
            "credentialId": "a3e15f8b-27c1-42ae-90cf-a615ad87854f",
            "keyValue": "a2V5",
            "rpId": "example.com",
            "counter": 0,
        }
        status, warnings = self.convert_passkeys(
            [
                complete,
                complete | {"rpId": "second.example", "counter": 5},
                {"rpId": "third.example", "counter": 2},
            ]
        )
        self.assertEqual(status, 2)
        self.assertNotIn("Passkey 1 in entry", warnings)
        self.assertIn(
            "Passkey 2 in entry 'example' (item 1, rpId 'second.example'): "
            "nonzero counter",
            warnings,
        )
        self.assertIn(
            "Passkey 3 in entry 'example' (item 1, rpId 'third.example'): "
            "nonzero counter",
            warnings,
        )
        self.assertIn("incomplete passkey (missing: keyValue, credentialId)", warnings)
        self.assertNotIn("a2V5", warnings)
        self.assertNotIn(complete["credentialId"], warnings)


class PasswordHistoryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = os.path.join(self.temp.name, "output.kdbx")
        self.input = os.path.join(self.temp.name, "input.json")
        self.item = {
            "name": "example",
            "type": 1,
            "object": "item",
            "folderId": "folder-id",
            "login": {"username": "current-user", "password": "current-password"},
        }
        self.vault = {
            "encrypted": False,
            "folders": [{"id": "folder-id", "name": "folder", "object": "my-folder"}],
            "items": [self.item],
        }

    def run_convert(self):
        with open(self.input, "w", encoding="utf-8") as handle:
            json.dump(self.vault, handle)
        with (
            patch.dict(os.environ, {"BITWARDEN_PASS": __MASTER_PASS__}, clear=True),
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            status = convert.convert(
                {"input": self.input, "output": self.output, "sync": False, "json": ""}
            )
        return status, stderr.getvalue()

    def entry(self):
        return cast(
            Entry,
            pykeepass.PyKeePass(self.output, password=__MASTER_PASS__).find_entries(
                title="example", first=True
            ),
        )

    def test_password_history_roundtrip(self):
        self.item["creationDate"] = "2020-01-01T00:00:00Z"
        self.item["passwordHistory"] = [
            {"password": "newer-old", "lastUsedDate": "2024-06-02T10:30:45.123Z"},
            {
                "password": "older",
                "lastUsedDate": "2023-01-02T03:04:05.678+02:00",
                "additional": {"reason": "rotation"},
            },
        ]
        status, warning = self.run_convert()
        self.assertEqual(status, 0, warning)
        entry = self.entry()
        self.assertEqual(entry.password, "current-password")
        self.assertEqual(entry.username, "current-user")
        self.assertEqual(
            [old.password for old in entry.history], ["older", "newer-old"]
        )
        self.assertEqual(
            entry.history[0].mtime, datetime(2023, 1, 2, 1, 4, 5, tzinfo=timezone.utc)
        )
        self.assertEqual(
            entry.history[0].ctime, datetime(2020, 1, 1, tzinfo=timezone.utc)
        )
        self.assertEqual(
            entry.history[1].mtime,
            datetime(2024, 6, 2, 10, 30, 45, tzinfo=timezone.utc),
        )
        self.assertIsNone(
            entry.history[0].get_custom_property("BITWARDEN_PASSWORD_HISTORY_METADATA")
        )

    def test_invalid_history_is_preserved_and_warned(self):
        invalid = [
            {"password": "missing-date"},
            {"password": "bad-date", "lastUsedDate": "invalid"},
            {"password": "naive-date", "lastUsedDate": "2024-01-01T00:00:00"},
            None,
        ]
        self.item["passwordHistory"] = [
            {"password": "valid", "lastUsedDate": "2024-01-01T00:00:00Z"},
            *invalid,
        ]
        status, warning = self.run_convert()
        self.assertEqual(status, 2)
        self.assertIn("could not be imported into KeePass history", warning)
        self.assertNotIn("missing-date", warning)
        entry = self.entry()
        self.assertEqual([old.password for old in entry.history], ["valid"])
        value = entry.get_custom_property("BITWARDEN_PASSWORD_HISTORY_UNIMPORTED")
        assert value is not None
        self.assertEqual(json.loads(value), invalid)
        self.assertTrue(
            entry.is_custom_property_protected("BITWARDEN_PASSWORD_HISTORY_UNIMPORTED")
        )

    def test_invalid_scalar_history_is_not_dropped(self):
        for invalid in (False, 0):
            with self.subTest(value=invalid):
                self.item["passwordHistory"] = invalid
                status, warning = self.run_convert()
                self.assertEqual(status, 2)
                self.assertIn("could not be imported into KeePass history", warning)
                value = self.entry().get_custom_property(
                    "BITWARDEN_PASSWORD_HISTORY_UNIMPORTED"
                )
                assert value is not None
                self.assertEqual(json.loads(value), invalid)

    def test_history_is_only_on_primary_entry_with_multiple_passkeys(self):
        self.item["creationDate"] = "2020-01-01T00:00:00Z"
        self.item["revisionDate"] = "2024-01-01T12:00:00Z"
        self.item["passwordHistory"] = [
            {"password": "old-password", "lastUsedDate": "2024-01-01T00:00:00Z"}
        ]
        passkey = {
            "credentialId": "a3e15f8b-27c1-42ae-90cf-a615ad87854f",
            "keyValue": "a2V5",
            "rpId": "example.com",
        }
        self.item["login"]["fido2Credentials"] = [passkey, passkey, passkey]
        status, warning = self.run_convert()
        self.assertEqual(status, 0, warning)
        database = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
        for title in ("example", "example (1)", "example (2)"):
            entry = cast(Entry, database.find_entries(title=title, first=True))
            expected_history = ["old-password"] if title == "example" else []
            self.assertEqual([old.password for old in entry.history], expected_history)
            self.assertEqual(entry.password, "current-password")
            self.assertIn("Passkey", entry.tags)
            self.assertEqual(entry.ctime, datetime(2020, 1, 1, tzinfo=timezone.utc))
            self.assertEqual(entry.mtime, datetime(2024, 1, 1, 12, tzinfo=timezone.utc))

    def test_unimported_history_is_only_preserved_on_primary_entry(self):
        self.item["passwordHistory"] = [{"password": "no-date"}]
        passkey = {
            "credentialId": "a3e15f8b-27c1-42ae-90cf-a615ad87854f",
            "keyValue": "a2V5",
            "rpId": "example.com",
        }
        self.item["login"]["fido2Credentials"] = [passkey, passkey]
        status, warning = self.run_convert()
        self.assertEqual(status, 2)
        self.assertIn("could not be imported into KeePass history", warning)
        database = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
        primary = cast(Entry, database.find_entries(title="example", first=True))
        additional = cast(Entry, database.find_entries(title="example (1)", first=True))
        value = primary.get_custom_property("BITWARDEN_PASSWORD_HISTORY_UNIMPORTED")
        assert value is not None
        self.assertEqual(json.loads(value), self.item["passwordHistory"])
        self.assertTrue(
            primary.is_custom_property_protected(
                "BITWARDEN_PASSWORD_HISTORY_UNIMPORTED"
            )
        )
        self.assertIsNone(
            additional.get_custom_property("BITWARDEN_PASSWORD_HISTORY_UNIMPORTED")
        )
        self.assertEqual(additional.password, "current-password")

    def test_item_timestamps_roundtrip_and_ignored_fields(self):
        self.item["creationDate"] = "2020-01-02T03:04:05.123+02:00"
        self.item["revisionDate"] = "2024-06-02T10:30:45.456Z"
        self.item["login"]["passwordRevisionDate"] = "2024-01-01T00:00:00Z"
        self.item["reprompt"] = 1
        status, warning = self.run_convert()
        self.assertEqual(status, 0, warning)
        entry = self.entry()
        self.assertEqual(
            entry.ctime, datetime(2020, 1, 2, 1, 4, 5, tzinfo=timezone.utc)
        )
        self.assertEqual(
            entry.mtime, datetime(2024, 6, 2, 10, 30, 45, tzinfo=timezone.utc)
        )
        self.assertIsNone(entry.get_custom_property("BITWARDEN_ITEM_TIMESTAMPS"))

    def test_invalid_item_timestamps_are_not_imported_and_warned(self):
        self.item["creationDate"] = "not-a-date"
        self.item["revisionDate"] = False
        status, warning = self.run_convert()
        self.assertEqual(status, 2)
        self.assertIn("could not be imported into KeePass timestamps", warning)
        self.assertNotIn("not-a-date", warning)
        self.assertIsNone(self.entry().get_custom_property("BITWARDEN_ITEM_TIMESTAMPS"))

    def test_shared_vault_associations_are_ignored(self):
        self.item["organizationId"] = "organization-id"
        self.item["collectionIds"] = ["shared-collection-id"]
        status, warning = self.run_convert()
        self.assertEqual(status, 0, warning)
        self.assertNotIn("$.items[].organizationId", warning)
        self.assertNotIn("$.items[].collectionIds", warning)
        self.assertEqual(self.entry().password, "current-password")

    def test_selected_bitwarden_metadata_does_not_warn(self):
        self.item["id"] = "item-id"
        self.item["favorite"] = True
        self.item["login"]["httpAuthenticationEnabled"] = True
        status, warning = self.run_convert()
        self.assertEqual(status, 0, warning)
        self.assertEqual(self.entry().password, "current-password")

    def test_cli_object_markers_are_ignored(self):
        self.item["organizationId"] = "organization-id"
        self.item["collectionIds"] = ["shared-collection-id"]
        self.item["object"] = "unexpected"
        self.vault["folders"][0]["object"] = "unexpected"
        status, warning = self.run_convert()
        self.assertEqual(status, 2)
        self.assertIn("$.items[].object", warning)
        self.assertIn("$.folders[].object", warning)
        self.assertNotIn("$.items[].organizationId", warning)
        self.assertNotIn("$.items[].collectionIds", warning)


class TestSSHKeyConversion(unittest.TestCase):
    """Test conversion of Bitwarden SSH key items"""

    def test_full_ssh_key(self):
        """Tests conversion of a standard SSH key item."""
        item = {
            "name": "test_ssh",
            "type": 5,
            "notes": "Initial notes.",
            "sshKey": {
                "privateKey": "PRIVATE_KEY_DATA",
                "publicKey": "PUBLIC_KEY_DATA",
                "keyFingerprint": "FINGERPRINT_DATA",
            },
        }
        title, username, password, url, notes, totp = (
            convert.KeePassConvert._KeePassConvert__item_to_entry(item)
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
        item = {
            "name": "test_ssh_no_notes",
            "type": 5,
            "notes": None,
            "sshKey": {
                "privateKey": "PRIVATE_KEY_DATA",
                "publicKey": "PUBLIC_KEY_DATA",
                "keyFingerprint": "FINGERPRINT_DATA",
            },
        }
        title, username, password, url, notes, totp = (
            convert.KeePassConvert._KeePassConvert__item_to_entry(item)
        )
        self.assertEqual(title, "test_ssh_no_notes - SSH Key")
        self.assertEqual(password, "PRIVATE_KEY_DATA")
        expected_notes = "Fingerprint: FINGERPRINT_DATA\nPublic Key: PUBLIC_KEY_DATA"
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_missing_public_key(self):
        """Tests conversion of an SSH key item missing a public key."""
        item = {
            "name": "test_ssh_no_public",
            "type": 5,
            "notes": "Some notes.",
            "sshKey": {
                "privateKey": "PRIVATE_KEY_DATA",
                "keyFingerprint": "FINGERPRINT_DATA",
            },
        }
        title, username, password, url, notes, totp = (
            convert.KeePassConvert._KeePassConvert__item_to_entry(item)
        )
        self.assertEqual(title, "test_ssh_no_public - SSH Key")
        self.assertEqual(password, "PRIVATE_KEY_DATA")
        expected_notes = "Some notes.\nFingerprint: FINGERPRINT_DATA"
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_missing_fingerprint(self):
        """Tests conversion of an SSH key item missing a fingerprint."""
        item = {
            "name": "test_ssh_no_fingerprint",
            "type": 5,
            "notes": "Some notes.",
            "sshKey": {
                "privateKey": "PRIVATE_KEY_DATA",
                "publicKey": "PUBLIC_KEY_DATA",
            },
        }
        title, username, password, url, notes, totp = (
            convert.KeePassConvert._KeePassConvert__item_to_entry(item)
        )
        self.assertEqual(title, "test_ssh_no_fingerprint - SSH Key")
        self.assertEqual(password, "PRIVATE_KEY_DATA")
        expected_notes = "Some notes.\nPublic Key: PUBLIC_KEY_DATA"
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_missing_private_key(self):
        """Tests conversion of an SSH key item missing a private key."""
        item = {
            "name": "test_ssh_no_private",
            "type": 5,
            "notes": "Some notes.",
            "sshKey": {
                "publicKey": "PUBLIC_KEY_DATA",
                "keyFingerprint": "FINGERPRINT_DATA",
            },
        }
        title, username, password, url, notes, totp = (
            convert.KeePassConvert._KeePassConvert__item_to_entry(item)
        )
        self.assertEqual(title, "test_ssh_no_private - SSH Key")
        self.assertEqual(password, "")
        expected_notes = (
            "Some notes.\nFingerprint: FINGERPRINT_DATA\nPublic Key: PUBLIC_KEY_DATA"
        )
        self.assertEqual(notes, expected_notes)

    def test_ssh_key_empty_sshkey_object(self):
        """Tests conversion of an SSH key item with an empty sshKey object."""
        item = {
            "name": "test_ssh_empty",
            "type": 5,
            "notes": "Some notes.",
            "sshKey": {},
        }
        title, username, password, url, notes, totp = (
            convert.KeePassConvert._KeePassConvert__item_to_entry(item)
        )
        self.assertEqual(title, "test_ssh_empty - SSH Key")
        self.assertEqual(password, "")
        self.assertEqual(notes, "Some notes.")


class FieldsAndAttachmentsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = os.path.join(self.temp.name, "output.kdbx")
        self.vault = {
            "encrypted": False,
            "folders": [],
            "items": [
                {
                    "name": "example",
                    "type": 1,
                    "login": {"username": "user", "password": "password"},
                    "fields": [
                        {"name": "text", "type": 0, "value": "hello"},
                        {"name": "secret", "type": 1, "value": "hidden"},
                        {"name": "enabled", "type": 2, "value": True},
                        {"name": "text", "type": 0, "value": "duplicate"},
                        {"name": "Password", "type": 0, "value": "custom"},
                    ],
                }
            ],
        }

    def write_json(self):
        path = os.path.join(self.temp.name, "input.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.vault, handle)
        return path

    def write_zip(self, files=None):
        path = os.path.join(self.temp.name, "input.zip")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("data.json", json.dumps(self.vault))
            for name, data in (files or {}).items():
                archive.writestr(name, data)
        return path

    def run_convert(self, path, include=False, session=None):
        env = {"BITWARDEN_PASS": __MASTER_PASS__}
        if session is not None:
            env["BW_SESSION"] = session
        with (
            patch.dict(os.environ, env, clear=True),
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            status = convert.convert(
                {
                    "sync": False,
                    "input": path,
                    "output": self.output,
                    "json": "",
                    "include_attachments": include,
                }
            )
        return status, stderr.getvalue()

    def entry(self) -> Entry:
        return cast(
            Entry,
            pykeepass.PyKeePass(self.output, password=__MASTER_PASS__).find_entries(
                title="example", first=True
            ),
        )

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

    def test_property_overwrite_preserves_requested_encoding_and_protection(self):
        db = pykeepass.create_database(self.output, password=__MASTER_PASS__)
        entry = db.add_entry(db.root_group, "entry", "", "")
        write = getattr(convert.KeePassConvert, "_KeePassConvert__set_property")
        write(entry, "property", "old", protect=True)
        write(entry, "property", {"value": "é"}, encode_json=True, protect=False)
        self.assertEqual(entry.get_custom_property("property"), '{"value": "é"}')
        self.assertFalse(entry.is_custom_property_protected("property"))
        self.assertNotIn("property (1)", entry.custom_properties)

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

    def test_empty_unread_values_do_not_warn_or_change_exit_status(self):
        self.vault["unused_null"] = None
        self.vault["unused_array"] = []
        self.vault["folders"] = [{"id": "folder", "name": "folder", "unused": {}}]
        item = self.vault["items"][0]
        item.update({"unused_text": "", "unused_object": {}})
        item["fields"].append({"name": "field", "type": 0, "linkedId": ""})
        item["login"].update(
            {
                "unused": None,
                "uris": [{"uri": "https://example.com", "match": None}],
                "fido2Credentials": [{}],
            }
        )
        status, warning = self.run_convert(self.write_json())
        self.assertEqual(status, 0)
        self.assertNotIn("Unread JSON keys", warning)
        self.assertNotIn("incomplete", warning)

    def test_false_zero_and_populated_unread_values_are_reported(self):
        item = self.vault["items"][0]
        item.update(
            {
                "unused_false": False,
                "unused_zero": 0,
                "unused_array": [None],
                "unused_object": {"nested": None},
            }
        )
        item["login"]["unused"] = "value"
        status, warning = self.run_convert(self.write_json())
        self.assertEqual(status, 2)
        for path in (
            "$.items[].unused_false",
            "$.items[].unused_zero",
            "$.items[].unused_array",
            "$.items[].unused_object",
            "$.items[].login.unused",
        ):
            self.assertIn(path, warning)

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

    def test_ambiguous_and_unmatched_attachments(self):
        self.vault["items"].append(dict(self.vault["items"][0]))
        path = self.write_zip(
            {
                "attachments/example/a": b"one",
                "attachments/unknown/b": b"two",
            }
        )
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
        database = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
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
                database = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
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
                result = convert.BitWarden(None, "password").attachment_filenames(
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
        database = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
        entries = database.entries
        assert entries is not None
        self.assertTrue(all(not entry.attachments for entry in entries))

    def test_unread_nested_keys_and_linked_field_warn(self):
        self.vault["items"][0]["login"]["newFeature"] = {"private": "do not print"}
        self.vault["items"][0]["fields"].append(
            {"name": "linked", "type": 3, "linkedId": 100, "value": None}
        )
        status, warning = self.run_convert(self.write_json())
        self.assertEqual(status, 2)
        self.assertIn("$.items[].login.newFeature", warning)
        self.assertNotIn("do not print", warning)
        self.assertIn("not live links", warning)
        entry = self.entry()
        value = entry.get_custom_property("linked")
        self.assertIsNotNone(value)
        assert value is not None
        self.assertEqual(json.loads(value), {"linkedId": 100, "target": "username"})
        self.assertTrue(entry.is_custom_property_protected("linked"))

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
        database = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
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


class LiveAttachmentExportTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = os.path.join(self.temp.name, "output.kdbx")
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
            with zipfile.ZipFile(self.zip_path, "w") as archive:
                archive.writestr(
                    "data.json",
                    json.dumps(
                        {"encrypted": False, "folders": [], "items": [zip_item]}
                    ),
                )
                archive.writestr("attachments/exported name/file.bin", b"attachment")
            return subprocess.CompletedProcess(command, 0, "")
        self.fail(f"Unexpected command: {command}")

    def convert_live(self, include, sync=False):
        with (
            patch.dict(os.environ, {"BITWARDEN_PASS": __MASTER_PASS__}, clear=True),
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
            patch(
                "bitwarden_to_keepass.convert.subprocess.run", side_effect=self.run_bw
            ),
        ):
            status = convert.convert(
                {
                    "input": None,
                    "output": self.output,
                    "sync": sync,
                    "json": self.json_output,
                    "include_attachments": include,
                }
            )
        return status, stderr.getvalue()

    def test_live_zip_import_preserves_other_items_and_warns_about_missing_files(self):
        status, warnings = self.convert_live(include=True, sync=True)
        self.assertEqual(status, 2)
        self.assertIn("Some live vault attachments were not found", warnings)
        self.assertNotIn("$.items[].attachments", warnings)
        commands = [command[1] for command in self.commands]
        self.assertLess(commands.index("sync"), commands.index("export"))
        assert self.zip_path is not None
        self.assertFalse(os.path.exists(self.zip_path))
        database = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)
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
            patch.dict(os.environ, {"BITWARDEN_PASS": __MASTER_PASS__}, clear=True),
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


class PatchTest(unittest.TestCase):
    """Test if convert.py can handle patching a database"""

    def setUp(self):
        os.environ.pop("BW_PASSWORD", None)
        os.environ["BITWARDEN_PASS"] = __MASTER_PASS__
        os.environ["PATCH_PASS"] = __MASTER_PASS__

        _, self.output = tempfile.mkstemp()
        _, self.patch_kdbx = tempfile.mkstemp()

    @patch("getpass.getpass", create=True)
    def test_convert(self, getpass_func):
        """Entrypoint for test case"""
        getpass_func.return_value = __MASTER_PASS__

        # 1. Create the patch database
        patch_input_file = os.path.join(
            os.path.dirname(__file__), "resources", "test_patch.json"
        )
        convert.convert(
            {
                "sync": False,
                "input": patch_input_file,
                "output": self.patch_kdbx,
                "json": "",
                "replace": True,
            }
        )

        # 2. Run the main conversion with the patch
        main_input_file = os.path.join(
            os.path.dirname(__file__), "resources", "test.json"
        )
        convert.convert(
            {
                "sync": False,
                "input": main_input_file,
                "output": self.output,
                "json": "",
                "patch": self.patch_kdbx,
                "patch_password_env": "PATCH_PASS",
                "replace": True,
            }
        )

        # 3. Validate contents
        kpo = pykeepass.PyKeePass(self.output, password=__MASTER_PASS__)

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

    def tearDown(self):
        if os.path.exists(self.output):
            os.unlink(self.output)
        if os.path.exists(self.patch_kdbx):
            os.unlink(self.patch_kdbx)


##
# Main
##


if __name__ == "main":
    unittest.main()
