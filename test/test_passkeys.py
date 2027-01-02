"""Passkey conversion tests."""

import json

from test.support import ConversionTestCase


class PasskeyTest(ConversionTestCase):
    """Test if Bitwarden passkeys are imported as KeePassXC attributes"""

    def test_convert(self):
        """Entrypoint for test case"""

        self.convert_file(self.resource("test_passkey.json"))
        kpo = self.database()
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


class PasskeyMetadataTest(ConversionTestCase):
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
        return self.convert_captured(self.write_vault(vault))

    def test_metadata_preserved_per_passkey_and_counter_warning(self):
        base = self.passkey(userName="username")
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
        passkey = self.passkey()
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
        complete = self.passkey(counter=0)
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
