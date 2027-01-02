"""Shared helpers for the unittest suite."""

import io
import json
import os
import tempfile
import unittest
import zipfile
from typing import cast
from unittest.mock import patch

import pykeepass
from pykeepass.entry import Entry

from bitwarden_to_keepass import convert

__MASTER_PASS__ = "123456"


def validate_keepass(self):
    """Validate if the KeePass database has all the necessary entries"""

    # Load KeePass
    kpo = self.database()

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


class ConversionTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = os.path.join(self.temp.name, "output.kdbx")
        self.input = os.path.join(self.temp.name, "input.json")
        environment = patch.dict(
            os.environ, {"BITWARDEN_PASS": __MASTER_PASS__}, clear=True
        )
        environment.start()
        self.addCleanup(environment.stop)

    @staticmethod
    def resource(name):
        return os.path.join(os.path.dirname(__file__), "resources", name)

    def convert_file(self, input_path, **options):
        return convert.convert(
            {"sync": False, "input": input_path, "output": self.output, "json": ""}
            | options
        )

    def database(self, password=__MASTER_PASS__):
        return pykeepass.PyKeePass(self.output, password=password)

    def entry(self, title="example"):
        return cast(Entry, self.database().find_entries(title=title, first=True))

    def write_vault(self, vault):
        with open(self.input, "w", encoding="utf-8") as handle:
            json.dump(vault, handle)
        return self.input

    @staticmethod
    def write_zip_export(path, vault, files):
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("data.json", json.dumps(vault))
            for name, data in files.items():
                archive.writestr(name, data)
        return path

    @staticmethod
    def passkey(**overrides):
        return {
            "credentialId": "a3e15f8b-27c1-42ae-90cf-a615ad87854f",
            "keyValue": "a2V5",
            "rpId": "example.com",
        } | overrides

    def convert_captured(self, input_path, **options):
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            status = self.convert_file(input_path, **options)
        return status, stderr.getvalue()


class VaultTestCase(ConversionTestCase):
    def setUp(self):
        super().setUp()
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
        return self.write_vault(self.vault)

    def write_zip(self, files=None):
        return self.write_zip_export(
            os.path.join(self.temp.name, "input.zip"), self.vault, files or {}
        )

    def run_convert(self, path, include=False, session=None):
        env = {"BW_SESSION": session} if session is not None else {}
        with patch.dict(os.environ, env):
            return self.convert_captured(path, include_attachments=include)
