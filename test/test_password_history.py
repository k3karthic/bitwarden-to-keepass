"""Password history conversion tests."""

import json
from datetime import datetime, timezone
from typing import cast

from pykeepass.entry import Entry

from test.support import ConversionTestCase


class PasswordHistoryTest(ConversionTestCase):
    def setUp(self):
        super().setUp()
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
        return self.convert_captured(self.write_vault(self.vault))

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
        passkey = self.passkey()
        self.item["login"]["fido2Credentials"] = [passkey, passkey, passkey]
        status, warning = self.run_convert()
        self.assertEqual(status, 0, warning)
        database = self.database()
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
        passkey = self.passkey()
        self.item["login"]["fido2Credentials"] = [passkey, passkey]
        status, warning = self.run_convert()
        self.assertEqual(status, 2)
        self.assertIn("could not be imported into KeePass history", warning)
        database = self.database()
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
