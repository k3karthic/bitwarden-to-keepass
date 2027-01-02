#!/usr/bin/env python3
"""Export Bitwarden vault to a KeePass database"""

# -*- coding: utf-8 -*-

##
# Imports
##

import argparse
import base64
import getpass
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
import zipfile
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any

import pykeepass
from pykeepass.entry import reserved_keys

##
# Classes
##


class Bitwarden:
    """Interact with the Bitwarden CLI or JSON vault"""

    BASE64_PREFIXES = ["b64:", "b64."]

    def __init__(self, vault, password):
        self.vault = vault
        self.password = password

        self.folders = None
        self.items = None

        self.env = os.environ.copy()
        if self.vault is None:
            self.env["BW_PASSWORD"] = self.password

    def login(self, email):
        """Log in with BW_EMAIL when the CLI is logged out."""
        try:
            status_out = subprocess.run(
                ["bw", "status", "--raw", "--nointeraction"],
                capture_output=True,
                check=True,
                text=True,
                env=self.env,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print("Failed to read Bitwarden CLI status.", file=sys.stderr)
            if hasattr(e, "stderr") and e.stderr:
                print(f"Error from bw: {e.stderr.strip()}", file=sys.stderr)
            sys.exit(1)

        try:
            status = json.loads(status_out.stdout).get("status")
        except json.decoder.JSONDecodeError:
            print("Failed to parse Bitwarden CLI status.", file=sys.stderr)
            print(f"Received: {status_out.stdout}", file=sys.stderr)
            sys.exit(1)

        if status != "unauthenticated":
            return

        print("Logging in...")
        try:
            subprocess.run(
                [
                    "bw",
                    "login",
                    email,
                    "--passwordenv",
                    "BW_PASSWORD",
                    "--raw",
                    "--nointeraction",
                ],
                capture_output=True,
                check=True,
                text=True,
                env=self.env,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print("Failed to log in to Bitwarden.", file=sys.stderr)
            if hasattr(e, "stderr") and e.stderr:
                print(f"Error from bw: {e.stderr.strip()}", file=sys.stderr)
            sys.exit(1)

    def unlock_and_get_session(self):
        """Unlock the vault and export the session key to the environment."""
        try:
            run_out = subprocess.run(
                [
                    "bw",
                    "unlock",
                    "--passwordenv",
                    "BW_PASSWORD",
                    "--raw",
                    "--nointeraction",
                ],
                capture_output=True,
                check=True,
                text=True,
                env=self.env,
                stdin=subprocess.DEVNULL,
            )
            session_key = run_out.stdout.strip()
            if not session_key:
                print("Failed to get session key from Bitwarden CLI.", file=sys.stderr)
                sys.exit(1)
            self.env["BW_SESSION"] = session_key
            del self.env["BW_PASSWORD"]
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(
                f"Failed to unlock Bitwarden vault. Is 'bw' installed and in your PATH?",
                file=sys.stderr,
            )
            if hasattr(e, "stderr") and e.stderr:
                print(f"Error from bw: {e.stderr.strip()}", file=sys.stderr)
            sys.exit(1)

    def sync(self):
        """Sync Bitwarden vault using cli"""

        subprocess.run(
            ["bw", "sync"],
            capture_output=True,
            check=False,
            text=True,
            env=self.env,
        )

    @staticmethod
    def _parse_bitwarden_list_response(output, resource):
        try:
            return json.loads(output)
        except json.decoder.JSONDecodeError as e:
            print(f"Failed to parse {resource} from Bitwarden: {e}", file=sys.stderr)
            print(f"Received: {output}", file=sys.stderr)
            sys.exit(-1)

    def fetch_bitwarden_folders(self):
        """List folders from bw cli or provided vault"""

        if self.vault is not None:
            self.folders = self.vault.get("folders", [])
            return self.folders

        run_out = subprocess.run(
            ["bw", "list", "folders"],
            capture_output=True,
            check=False,
            text=True,
            env=self.env,
        )

        self.folders = self._parse_bitwarden_list_response(run_out.stdout, "folders")
        return self.folders

    def fetch_bitwarden_items(self):
        """List items from bw cli or provided vault"""

        if self.vault is not None:
            self.items = self.vault["items"]
            return self.items

        run_out = subprocess.run(
            ["bw", "list", "items"],
            capture_output=True,
            check=False,
            text=True,
            env=self.env,
        )

        self.items = self._parse_bitwarden_list_response(run_out.stdout, "items")
        return self.items

    def attachment_filenames(self, item_id):
        """Read attachment names for one exact item using an existing CLI session."""
        try:
            result = subprocess.run(
                ["bw", "get", "item", item_id, "--nointeraction"],
                capture_output=True,
                check=True,
                text=True,
                env=self.env,
                stdin=subprocess.DEVNULL,
            )
            item = json.loads(result.stdout)
            if not isinstance(item, dict) or item.get("id") != item_id:
                return None
            if "attachments" not in item:
                return None
            attachments = item["attachments"]
            if attachments is None:
                return Counter()
            if not isinstance(attachments, list):
                return None
            names = []
            for attachment in attachments:
                if not isinstance(attachment, dict) or not isinstance(
                    attachment.get("fileName"), str
                ):
                    return None
                names.append(attachment["fileName"])
            return Counter(names)
        except (
            FileNotFoundError,
            subprocess.CalledProcessError,
            json.JSONDecodeError,
        ) as err:
            detail = type(err).__name__
            if isinstance(err, subprocess.CalledProcessError):
                detail += f" (exit status {err.returncode})"
            elif isinstance(err, json.JSONDecodeError):
                detail += f" (line {err.lineno}, column {err.colno})"
            print(
                f"Failed to read attachment metadata for item {item_id!r}: {detail}",
                file=sys.stderr,
            )
            return None

    def export_zip(self, output):
        """Export the unlocked vault, including attachments, to a ZIP file."""
        try:
            subprocess.run(
                [
                    "bw",
                    "export",
                    "--format",
                    "zip",
                    "--output",
                    output,
                    "--nointeraction",
                ],
                capture_output=True,
                check=True,
                text=True,
                env=self.env,
                stdin=subprocess.DEVNULL,
            )
        except (FileNotFoundError, subprocess.CalledProcessError):
            print("Failed to export Bitwarden attachments as ZIP.", file=sys.stderr)
            sys.exit(1)
        if not os.path.isfile(output) or not zipfile.is_zipfile(output):
            print("Bitwarden did not produce a valid ZIP export.", file=sys.stderr)
            sys.exit(1)

    def export_json(self, output):
        """Export JSON vault"""

        with open(os.path.expanduser(output), "w", encoding="utf-8") as f_handle:
            f_handle.write(
                json.dumps(
                    {"encrypted": False, "folders": self.folders, "items": self.items}
                )
            )


class KeePassConvert:
    """Convert Bitwarden items to KeePass entries"""

    ATTACHMENT_METADATA = "BITWARDEN_ATTACHMENTS_METADATA"
    PASSKEY_TAG = "Passkey"
    PASSKEY_CREDENTIAL_ID = "KPEX_PASSKEY_CREDENTIAL_ID"
    PASSKEY_PRIVATE_KEY_PEM = "KPEX_PASSKEY_PRIVATE_KEY_PEM"
    PASSKEY_RELYING_PARTY = "KPEX_PASSKEY_RELYING_PARTY"
    PASSKEY_USERNAME = "KPEX_PASSKEY_USERNAME"
    PASSKEY_USER_HANDLE = "KPEX_PASSKEY_USER_HANDLE"
    PASSKEY_METADATA_PREFIX = "BITWARDEN_PASSKEY_"
    PASSWORD_HISTORY_UNIMPORTED = "BITWARDEN_PASSWORD_HISTORY_UNIMPORTED"

    def __init__(self, output, password):
        self.kp_db = pykeepass.create_database(output, password=password)
        self.groups = None

    @staticmethod
    def __remove_control_characters(value: Any) -> Any:
        """Return a copy with characters forbidden by KeePass XML removed."""
        if isinstance(value, str):
            return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value)
        if isinstance(value, list):
            return [KeePassConvert.__remove_control_characters(item) for item in value]
        if isinstance(value, dict):
            return {
                key: KeePassConvert.__remove_control_characters(item)
                for key, item in value.items()
            }
        return value

    @staticmethod
    def __convert_login(item):
        title = item["name"]
        notes = item.get("notes", "") or ""
        url = None

        if len(item["login"].get("uris", []) or []) > 0:
            urls = [i["uri"] or "" for i in item["login"]["uris"]]
            url = urls[0]

            if len(urls) > 1:
                notes = "{}\n{}".format(notes, "\n".join(urls[1:]))

        username = item["login"].get("username", "") or ""
        password = item["login"].get("password", "") or ""
        totp = item["login"].get("totp", "") or ""

        return title, username, password, url, notes, totp

    @staticmethod
    def __convert_note(item):
        return (
            f"{item['name']} - Secure Note",
            "",
            "",
            "",
            item.get("notes", "") or "",
            "",
        )

    @staticmethod
    def __convert_card(item):
        notes = item.get("notes", "") or ""

        # Add card info to the notes
        notes = notes + (
            "\n".join([f"{i}: {j}" for i, j in item.get("card", "").items()])
        )

        return (
            f"{item['name']} - Card",
            item.get("card", {}).get("brand", "") or "",
            item.get("card", {}).get("number", "") or "",
            "",
            notes,
            "",
        )

    @staticmethod
    def __convert_identity(item):
        notes = item.get("notes", "") or ""

        # Add identity info to the notes
        notes = notes + (
            "\n".join([f"{i}: {j}" for i, j in item.get("identity", "").items()])
        )

        return f"{item['name']} - Identity", "", "", "", notes, ""

    @staticmethod
    def __convert_ssh_key(item):
        notes = item.get("notes", "") or ""
        ssh_key_info = item.get("sshKey", {})
        public_key = ssh_key_info.get("publicKey", "") or ""
        fingerprint = ssh_key_info.get("keyFingerprint", "") or ""

        note_parts = []
        if notes:
            note_parts.append(notes)
        if fingerprint:
            note_parts.append(f"Fingerprint: {fingerprint}")
        if public_key:
            note_parts.append(f"Public Key: {public_key}")

        notes = "\n".join(note_parts)

        return (
            f"{item['name']} - SSH Key",
            "",  # username
            ssh_key_info.get("privateKey", "") or "",  # password
            "",  # url
            notes,
            "",  # totp
        )

    @classmethod
    def __item_to_entry(cls, item):
        """Call the appropriate helper function based on the item type"""

        item_type = item["type"]

        if item_type == 1:
            return cls.__convert_login(item)

        if item_type == 2:
            return cls.__convert_note(item)

        if item_type == 3:
            return cls.__convert_card(item)

        if item_type == 4:
            return cls.__convert_identity(item)

        if item_type == 5:
            return cls.__convert_ssh_key(item)

        raise Exception(f"Unknown item type: {item_type}")

    @classmethod
    def __get_passkeys(cls, item: dict[str, Any]) -> list[dict[str, Any]]:
        """Return Bitwarden FIDO2 credentials for a login item."""

        if item.get("type") != 1:
            return []

        return item.get("login", {}).get("fido2Credentials") or []

    @staticmethod
    def __base64url_decode(value):
        """Decode Bitwarden's unpadded base64url strings."""

        if value is None:
            return b""

        for prefix in Bitwarden.BASE64_PREFIXES:
            if value.startswith(prefix):
                value = value[len(prefix) :]

        value = str(value).replace("-", "+").replace("_", "/")
        value += "=" * (-len(value) % 4)
        return base64.b64decode(value)

    @classmethod
    def __bitwarden_key_to_pem(cls, key_value):
        """Convert a Bitwarden PKCS#8 base64url private key to PEM (KeePassXC format)."""

        der = cls.__base64url_decode(key_value)
        pem_body = base64.b64encode(der).decode("ascii")
        return f"-----BEGIN PRIVATE KEY-----{pem_body}-----END PRIVATE KEY-----"

    @classmethod
    def __bitwarden_credential_id_to_kp(cls, credential_id: str | None) -> str:
        """Convert Bitwarden credentialId to KeePassXC format.

        Bitwarden exports credentialId as a UUID string (e.g.
        'a3e15f8b-27c1-42ae-90cf-a615ad87854f'). KeePassXC expects the raw
        bytes encoded as base64url without padding.
        """
        if not credential_id:
            return ""

        # Bitwarden exports credentialId as a UUID string
        if len(credential_id) == 36 and credential_id.count("-") == 4:
            try:
                raw_bytes = uuid.UUID(credential_id).bytes
                return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")
            except ValueError:
                pass

        # Fallback: already base64url-encoded raw bytes
        uuid_bytes = cls.__base64url_decode(credential_id)
        if len(uuid_bytes) == 16:
            return base64.urlsafe_b64encode(uuid_bytes).rstrip(b"=").decode("ascii")
        return credential_id

    @classmethod
    def __apply_passkey(cls, entry, passkey: dict[str, Any] | None):
        """Store a Bitwarden passkey using KeePassXC-compatible attributes."""

        if not passkey:
            return

        key_value = passkey.get("keyValue")
        credential_id = passkey.get("credentialId")
        rp_id = passkey.get("rpId")

        complete = bool(key_value and credential_id and rp_id)
        converted_keys = (
            {"keyValue", "credentialId", "rpId", "userName", "userHandle"}
            if complete
            else set()
        )
        for key, value in passkey.items():
            if key not in converted_keys:
                cls.__set_property(
                    entry,
                    cls.PASSKEY_METADATA_PREFIX + key,
                    value,
                    protect=True,
                    encode_json=True,
                )

        if not complete:
            return

        username = (
            passkey.get("userName")
            or passkey.get("userDisplayName")
            or entry.username
            or ""
        )
        user_handle = passkey.get("userHandle") or ""

        cls.__set_property(entry, cls.PASSKEY_USERNAME, username)
        cls.__set_property(
            entry,
            cls.PASSKEY_CREDENTIAL_ID,
            cls.__bitwarden_credential_id_to_kp(credential_id),
            protect=True,
        )
        cls.__set_property(
            entry,
            cls.PASSKEY_PRIVATE_KEY_PEM,
            cls.__bitwarden_key_to_pem(key_value),
            protect=True,
        )
        cls.__set_property(entry, cls.PASSKEY_RELYING_PARTY, rp_id)
        cls.__set_property(entry, cls.PASSKEY_USER_HANDLE, user_handle, protect=True)

        tags = list(entry.tags or [])
        if cls.PASSKEY_TAG not in tags:
            tags.append(cls.PASSKEY_TAG)
            entry.tags = tags

    def __add_entry(
        self,
        dest_group,
        title,
        username,
        password,
        url,
        notes,
        otp_value,
        passkey: dict[str, Any] | None = None,
    ):
        """Add a KeePass entry and attach passkey metadata when present."""

        entry = self.kp_db.add_entry(
            dest_group,
            title,
            username,
            password,
            url=url,
            notes=notes,
            otp=otp_value,
        )
        self.__apply_passkey(entry, passkey)
        return entry

    @staticmethod
    def __set_property(
        entry,
        name,
        value,
        *,
        collision="overwrite",
        encode_json=False,
        protect=False,
        avoid_reserved=False,
    ):
        if collision == "suffix":
            base_name = name
            suffix = 1
            while (avoid_reserved and name in reserved_keys) or (
                name in entry.custom_properties
            ):
                name = f"{base_name} ({suffix})"
                suffix += 1
        elif collision != "overwrite":
            raise ValueError(f"Unknown property collision policy: {collision}")
        if encode_json:
            value = json.dumps(value, ensure_ascii=False)
        entry.set_custom_property(name, value, protect=protect)

    @staticmethod
    def __apply_item_timestamps(entry, item, warnings):
        for key, attribute in (("creationDate", "ctime"), ("revisionDate", "mtime")):
            value = item.get(key)
            if value is None or value == "" or value == [] or value == {}:
                continue
            try:
                if not isinstance(value, str):
                    raise ValueError
                timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if timestamp.utcoffset() is None:
                    raise ValueError
                setattr(entry, attribute, timestamp.astimezone(timezone.utc))
            except (ValueError, OverflowError):
                warnings.add(
                    "Some item timestamps could not be imported into KeePass timestamps."
                )

    @classmethod
    def __apply_password_history(cls, entry, item, warnings):
        history = item.get("passwordHistory")
        if history is None or history == "" or history == [] or history == {}:
            return

        valid = []
        unimported = []
        if isinstance(history, list):
            for record in history:
                try:
                    if not isinstance(record, dict) or not isinstance(
                        record.get("password"), str
                    ):
                        raise ValueError
                    date = record.get("lastUsedDate")
                    if not isinstance(date, str):
                        raise ValueError
                    timestamp = datetime.fromisoformat(date.replace("Z", "+00:00"))
                    if timestamp.utcoffset() is None:
                        raise ValueError
                    valid.append((timestamp.astimezone(timezone.utc), record))
                except (ValueError, OverflowError):
                    unimported.append(record)
        else:
            unimported = history

        for timestamp, record in sorted(valid, key=lambda pair: pair[0]):
            entry.save_history()
            snapshot = entry.history[-1]
            snapshot.password = record["password"]
            snapshot.ctime = min(entry.ctime, timestamp) if entry.ctime else timestamp
            snapshot.atime = timestamp
            snapshot.mtime = timestamp

        if unimported or not isinstance(history, list):
            cls.__set_property(
                entry,
                cls.PASSWORD_HISTORY_UNIMPORTED,
                unimported,
                collision="suffix",
                encode_json=True,
                protect=True,
            )
            warnings.add(
                "Some password history records were preserved as data "
                "but could not be imported into KeePass history."
            )

    def folders_to_groups(self, folders_list, warnings=None):
        """Create KeePass folder structure based on Bitwarden folders"""

        warnings = warnings if warnings is not None else set()
        sanitized_folders = [
            self.__remove_control_characters(folder) for folder in folders_list
        ]
        changed_folders = [
            str(sanitized.get("name") or "(unnamed folder)")
            for folder, sanitized in zip(folders_list, sanitized_folders)
            if folder != sanitized
        ]
        if changed_folders:
            warnings.add(
                "Removed XML-incompatible control characters from folders: "
                + ", ".join(changed_folders)
            )

        groups_dict = {}

        for folder in sanitized_folders:
            names = folder["name"].split("/")

            group = None
            parent = self.kp_db.root_group
            path = ()
            for name in names:
                if name == "No Folder":
                    group = self.kp_db.root_group
                    break

                path += (name,)
                if path not in groups_dict:
                    groups_dict[path] = self.kp_db.add_group(parent, name)

                group = parent = groups_dict[path]

            groups_dict[folder["id"]] = group

        self.groups = groups_dict

    def items_to_entries(self, items_list, attachments=None, warnings=None):
        """Convert Bitwarden item to KeePass entry"""

        if self.groups is None:
            raise Exception("Run folders_to_groups before running items_to_entries")

        attachments = attachments or {}
        warnings = warnings if warnings is not None else set()
        seen_entries = Counter({})

        sanitized_items = [
            self.__remove_control_characters(item) for item in items_list
        ]
        changed_items = [
            str(sanitized.get("name") or "(unnamed item)")
            for item, sanitized in zip(items_list, sanitized_items)
            if item != sanitized
        ]
        if changed_items:
            warnings.add(
                "Removed XML-incompatible control characters from items: "
                + ", ".join(changed_items)
            )

        items_list = sanitized_items

        for item_index, item in enumerate(items_list):
            group_id = "root"
            dest_group = self.kp_db.root_group
            if (
                "folderId" in item
                and item["folderId"] in self.groups
                and self.groups[item["folderId"]] is not None
            ):
                group_id = item["folderId"]
                dest_group = self.groups[group_id]

            title, username, password, url, notes, totp = self.__item_to_entry(item)

            # The combination of group_id, title & username must be unique
            seen_key = "".join(
                (group_id or "", title, username if username is not None else "")
            )
            seen_entries[seen_key] += 1

            # Add a suffix in the following format for duplicate entries
            #   <title> (<count>) e.g., pass1 (2)
            if seen_entries[seen_key] > 1:
                title = "".join((title, " (", str(seen_entries[seen_key] - 1), ")"))

            otp_value = None
            if len(totp) > 0:
                if totp.startswith("otpauth://"):
                    otp_value = totp
                else:
                    otp_value = f"otpauth://totp/{title}:{username}?secret={totp}"

            passkeys = self.__get_passkeys(item)
            for passkey_index, passkey in enumerate(passkeys, start=1):
                identifier = (
                    f"Passkey {passkey_index} in entry {title!r} "
                    f"(item {item_index + 1}"
                )
                rp_id = passkey.get("rpId")
                if isinstance(rp_id, str) and rp_id:
                    identifier += f", rpId {rp_id!r}"
                identifier += ")"
                if passkey.get("counter") not in (None, "", 0, "0"):
                    warnings.add(
                        f"{identifier}: nonzero counter is stored as metadata, "
                        "but KeePassXC does not use it."
                    )
                missing = [
                    key
                    for key in ("keyValue", "credentialId", "rpId")
                    if not passkey.get(key)
                ]
                if missing and any(
                        VaultJsonParser.has_json_value(value) for value in passkey.values()
                ):
                    warnings.add(
                        f"{identifier}: incomplete passkey (missing: "
                        f"{', '.join(missing)}); data was stored as metadata."
                    )
            entry = self.__add_entry(
                dest_group,
                title,
                username,
                password,
                url,
                notes,
                otp_value,
                passkeys[0] if passkeys else None,
            )

            attachment_metadata = item.get("attachments")
            if attachment_metadata is not None and (
                not isinstance(attachment_metadata, (str, list, dict))
                or attachment_metadata
            ):
                self.__set_property(
                    entry,
                    self.ATTACHMENT_METADATA,
                    attachment_metadata,
                    protect=True,
                    encode_json=True,
                )

            for field in item.get("fields") or []:
                field_type = field.get("type", 0)
                name = field.get("name") or "Unnamed field"
                value = field.get("value")
                if field_type == 3:
                    linked_id = field.get("linkedId")
                    link_data = {"linkedId": linked_id}
                    if linked_id == 100:
                        link_data["target"] = "username"
                    elif linked_id == 101:
                        link_data["target"] = "password"
                    if value is not None:
                        link_data["value"] = value
                    value = link_data
                    warnings.add(
                        "Linked custom fields were stored as data, not live links."
                    )
                elif field_type not in (0, 1, 2):
                    warnings.add("Unknown custom field types may not be preserved.")
                if field_type != 3:
                    if value is None:
                        value = ""
                    elif not isinstance(value, str):
                        value = (
                            str(value).lower()
                            if isinstance(value, bool)
                            else str(value)
                        )
                self.__set_property(
                    entry,
                    name,
                    value,
                    collision="suffix",
                    encode_json=field_type == 3,
                    protect=field_type not in (0, 2),
                    avoid_reserved=True,
                )

            for archive_path, info, filename in attachments.get(item_index, []):
                with zipfile.ZipFile(archive_path) as archive:
                    binary_id = self.kp_db.add_binary(archive.read(info))
                entry.add_attachment(binary_id, filename)

            self.__apply_item_timestamps(entry, item, warnings)
            self.__apply_password_history(entry, item, warnings)

            for passkey in passkeys[1:]:
                seen_entries[seen_key] += 1
                passkey_title = "".join(
                    (title, " (", str(seen_entries[seen_key] - 1), ")")
                )
                passkey_entry = self.__add_entry(
                    dest_group,
                    passkey_title,
                    username,
                    password,
                    url,
                    notes,
                    otp_value,
                    passkey,
                )
                self.__apply_item_timestamps(passkey_entry, item, warnings)

    def apply_patch(self, patch_path, patch_password):
        """
        Apply entries from a patch kdbx into the current database.

        An entry from the patch is added only if no entry with the same
        (group name, title, username) already exists in the destination db.
        Groups present in the patch but missing in the destination are created.

        Returns a tuple (added, skipped) with counts.
        """
        print(f"Applying patch from: {patch_path}")

        try:
            patch_db = pykeepass.PyKeePass(patch_path, password=patch_password)
        except Exception as e:
            print(f"Failed to open patch file: {e}", file=sys.stderr)
            sys.exit(1)

        # Build a set of (group_name, title, username) that already exist
        existing = set()
        for entry in self.kp_db.entries:
            group_name = entry.group.name if entry.group else ""
            existing.add((group_name, entry.title or "", entry.username or ""))

        added = 0
        skipped = 0

        for entry in patch_db.entries:
            patch_group_name = entry.group.name if entry.group else ""
            key = (patch_group_name, entry.title or "", entry.username or "")

            if key in existing:
                print(
                    f"  SKIP (already exists): [{patch_group_name}] {entry.title} / {entry.username}"
                )
                skipped += 1
                continue

            dest_group = self._get_or_create_group(patch_group_name)

            added_entry = self.kp_db.add_entry(
                dest_group,
                entry.title or "",
                entry.username or "",
                entry.password or "",
                url=entry.url,
                notes=entry.notes,
                otp=entry.otp if entry.otp else None,
                tags=list(entry.tags or []),
            )

            for prop_key, prop_value in entry.custom_properties.items():
                self.__set_property(
                    added_entry,
                    prop_key,
                    prop_value,
                    protect=entry.is_custom_property_protected(prop_key),
                )
            for attachment in entry.attachments:
                binary_id = self.kp_db.add_binary(attachment.data)
                added_entry.add_attachment(binary_id, attachment.filename)
            for history_entry in entry.history:
                # noinspection PyProtectedMember
                # pykeepass has no public API for copying password history XML elements.
                copied = deepcopy(history_entry._element)
                added_entry.save_history()
                # noinspection PyProtectedMember
                # pykeepass has no public API for accessing the saved history XML element.
                placeholder = added_entry.history[-1]._element
                placeholder.getparent().replace(placeholder, copied)
                copied_entry = added_entry.history[-1]
                copied_entry.uuid = added_entry.uuid
                source_attachments = patch_db.find_attachments(
                    element=history_entry,
                    filename=".*",
                    regex=True,
                    recursive=False,
                    history=True,
                )
                target_attachments = self.kp_db.find_attachments(
                    element=copied_entry,
                    filename=".*",
                    regex=True,
                    recursive=False,
                    history=True,
                )
                if not isinstance(source_attachments, list) or not isinstance(
                    target_attachments, list
                ):
                    raise ValueError("Could not retrieve historical attachments")
                if len(source_attachments) != len(target_attachments):
                    raise ValueError("Historical attachment counts do not match")
                for source, target in zip(source_attachments, target_attachments):
                    target.id = self.kp_db.add_binary(source.data)

            if entry.ctime is not None:
                added_entry.ctime = entry.ctime
            if entry.mtime is not None:
                added_entry.mtime = entry.mtime
            print(f"  ADD: [{patch_group_name}] {entry.title} / {entry.username}")
            existing.add(key)
            added += 1

        print(f"Patch applied: {added} added, {skipped} skipped.")
        return added, skipped

    def _get_or_create_group(self, group_name):
        """Return the root group if group_name is empty/root, otherwise find or create a top-level group."""
        if not group_name or group_name == self.kp_db.root_group.name:
            return self.kp_db.root_group

        existing = self.kp_db.find_groups(name=group_name, first=True)
        if existing:
            return existing

        return self.kp_db.add_group(self.kp_db.root_group, group_name)

    def save(self):
        """Save the KeePass database"""

        self.kp_db.save()


##
# JSON and ZIP exports
##


class VaultJsonParser:
    """Parse vault JSON and identify fields not consumed by the converter."""

    VAULT_JSON_KEYS = frozenset({"encrypted", "folders", "items"})
    FOLDER_JSON_KEYS = frozenset({"id", "name"})
    ITEM_JSON_KEYS = frozenset(
        {
            "name",
            "id",
            "type",
            "favorite",
            "folderId",
            "organizationId",
            "collectionIds",
            "creationDate",
            "revisionDate",
            "reprompt",
            "notes",
            "fields",
            "attachments",
            "passwordHistory",
            "secureNote",
        }
    )
    ITEM_TYPE_JSON_KEYS = {
        1: frozenset({"login"}),
        3: frozenset({"card"}),
        4: frozenset({"identity"}),
        5: frozenset({"sshKey"}),
    }
    FIELD_JSON_KEYS = frozenset({"name", "type", "value", "linkedId"})
    LOGIN_JSON_KEYS = frozenset(
        {
            "uris",
            "username",
            "password",
            "totp",
            "fido2Credentials",
            "httpAuthenticationEnabled",
            "passwordRevisionDate",
        }
    )
    URI_JSON_KEYS = frozenset({"uri"})
    SSH_KEY_JSON_KEYS = frozenset({"privateKey", "publicKey", "keyFingerprint"})

    @staticmethod
    def parse_input_json(filename):
        """Parse input JSON file if provided"""

        if not filename:
            return None

        input_str = None
        if filename == "-":
            input_str = sys.stdin.read()
        elif zipfile.is_zipfile(os.path.expanduser(filename)):
            return ZipExport(filename).read_vault()
        else:
            with open(
                os.path.expanduser(filename), "r", encoding="utf-8"
            ) as file_handle:
                input_str = file_handle.read()

        return VaultJsonParser.parse_vault_json(input_str)

    @staticmethod
    def parse_vault_json(input_str):
        try:
            vault = json.loads(input_str)
            if vault["encrypted"] is True:
                print("Unsupported: exported json file is encrypted")
                sys.exit(-1)
        except json.decoder.JSONDecodeError as err:
            print(f"Failed to parse input JSON: {err}", file=sys.stderr)
            sys.exit(1)

        return vault

    @staticmethod
    def has_json_value(value):
        return value is not None and (
            not isinstance(value, (str, list, dict)) or bool(value)
        )

    @staticmethod
    def unread_json_keys(vault):
        """Find non-empty JSON values which are not consumed by the converter."""
        paths = set()

        def check(obj, allowed, path):
            if not isinstance(obj, dict):
                return
            for key in obj.keys() - allowed:
                if VaultJsonParser.has_json_value(obj[key]):
                    paths.add(f"{path}.{key}")

        check(vault, VaultJsonParser.VAULT_JSON_KEYS, "$")

        for folder in vault.get("folders") or []:
            check(
                folder,
                VaultJsonParser.FOLDER_JSON_KEYS
                | (
                    {"object"}
                    if folder.get("object") in ("folder", "my-folder")
                    else set()
                ),
                "$.folders[]",
            )
        for item in vault.get("items") or []:
            check(
                item,
                VaultJsonParser.ITEM_JSON_KEYS
                | ({"object"} if item.get("object") == "item" else set())
                | VaultJsonParser.ITEM_TYPE_JSON_KEYS.get(item.get("type"), set()),
                "$.items[]",
            )
            for field in item.get("fields") or []:
                check(field, VaultJsonParser.FIELD_JSON_KEYS, "$.items[].fields[]")
                if (
                    VaultJsonParser.has_json_value(field.get("linkedId"))
                    and field.get("type") != 3
                ):
                    paths.add("$.items[].fields[].linkedId")
            if item.get("type") == 1:
                login = item.get("login") or {}
                check(login, VaultJsonParser.LOGIN_JSON_KEYS, "$.items[].login")
                for uri in login.get("uris") or []:
                    check(uri, VaultJsonParser.URI_JSON_KEYS, "$.items[].login.uris[]")
            if item.get("type") == 5:
                check(
                    item.get("sshKey"),
                    VaultJsonParser.SSH_KEY_JSON_KEYS,
                    "$.items[].sshKey",
                )
        return paths


class ZipExport:
    """Read ZIP exports and match their attachments to vault items."""

    def __init__(self, filename):
        self.filename = os.path.expanduser(filename)

    @classmethod
    @contextmanager
    def from_live(cls, bw_vault):
        with tempfile.TemporaryDirectory(prefix="bw2kp-") as temp_dir:
            zip_path = os.path.join(temp_dir, "vault.zip")
            print("Exporting attachments from Bitwarden...")
            bw_vault.export_zip(zip_path)
            yield cls(zip_path)

    def read_vault(self):
        with zipfile.ZipFile(self.filename) as archive:
            try:
                input_str = archive.read("data.json").decode("utf-8-sig")
            except KeyError:
                print("ZIP export does not contain data.json.", file=sys.stderr)
                sys.exit(1)
        return VaultJsonParser.parse_vault_json(input_str)

    def import_local(self, kp_db, items, include, warnings, bw_vault):
        attachments = self.match_attachments(items, include, warnings, bw_vault)
        if include:
            self.verify_metadata(items, attachments, warnings)
        kp_db.items_to_entries(items, attachments, warnings)

    def index_attachments(self, include, warnings):
        directories = {}
        with zipfile.ZipFile(self.filename) as archive:
            for info in archive.infolist():
                if info.is_dir() or info.filename == "data.json":
                    continue
                if not info.filename.startswith("attachments/"):
                    warnings.add(
                        "Unrecognized files in the ZIP export were not imported."
                    )
                    continue
                if not include:
                    continue
                relative = info.filename[len("attachments/") :]
                item_name, separator, attachment_name = relative.rpartition("/")
                if not separator or not attachment_name:
                    warnings.add(
                        "Some ZIP attachments could not be matched uniquely to an item."
                    )
                else:
                    directories.setdefault(item_name, []).append(
                        (info, attachment_name)
                    )
        return directories

    def match_attachments(self, items, include, warnings, bw_vault):
        """Match archive attachments by item name without extracting archive paths."""
        attachments = {}
        names = {}
        for index, item in enumerate(items):
            names.setdefault(item["name"], []).append(index)
        directories = self.index_attachments(include, warnings)

        candidates = {}
        for directory in directories:
            matches = set(names.get(directory, []))
            base, separator, suffix = directory.rpartition("_")
            if separator and suffix.isascii() and suffix.isdigit() and int(suffix) > 0:
                matches.update(names.get(base, []))
            candidates[directory] = matches

        ambiguous = {
            index
            for matches in candidates.values()
            if len(matches) > 1
            for index in matches
        }
        metadata = {}
        for index in ambiguous:
            item_id = items[index].get("id")
            metadata[index] = (
                bw_vault.attachment_filenames(item_id)
                if isinstance(item_id, str) and item_id
                else None
            )
        if any(value is None for value in metadata.values()):
            warnings.add(
                "Could not read live Bitwarden attachment metadata; "
                "check item IDs and the BW_SESSION environment variable."
            )

        possible = {}
        for directory, matches in candidates.items():
            if len(matches) > 1 and all(
                metadata[index] is not None for index in matches
            ):
                filenames = Counter(name for _, name in directories[directory])
                possible[directory] = {
                    index for index in matches if metadata[index] == filenames
                }
            else:
                possible[directory] = matches

        occurrences = Counter(
            index for matches in possible.values() for index in matches
        )
        for directory, files in directories.items():
            matches = possible[directory]
            if len(matches) != 1 or occurrences[next(iter(matches))] != 1:
                warnings.add(
                    "Some ZIP attachments could not be matched uniquely to an item."
                )
                continue
            index = next(iter(matches))
            attachments[index] = [(self.filename, info, name) for info, name in files]
        return attachments

    @staticmethod
    def verify_metadata(items, attachments, warnings):
        """Warn when provided attachment metadata does not match imported ZIP files."""
        for index, item in enumerate(items):
            metadata = item.get("attachments")
            if metadata is None:
                continue
            if not isinstance(metadata, list) or any(
                not isinstance(attachment, dict)
                or not isinstance(attachment.get("fileName"), str)
                for attachment in metadata
            ):
                warnings.add("Some ZIP attachment metadata could not be verified.")
                continue
            expected = Counter(attachment["fileName"] for attachment in metadata)
            actual = Counter(name for _, _, name in attachments.get(index, []))
            if expected != actual:
                warnings.add("Some ZIP attachments do not match their metadata.")

    @classmethod
    def import_live(cls, kp_db, bw_vault, items, warnings):
        """Use ZIP item IDs to associate exported attachments with live items."""
        with cls.from_live(bw_vault) as zip_export:
            zip_items = zip_export.read_vault()["items"]
            zip_attachments = zip_export.match_attachments(
                zip_items, True, warnings, bw_vault
            )
            attachments = cls.match_live_items(
                zip_items, zip_attachments, items, warnings
            )
            cls.verify_live_metadata(items, attachments, warnings)
            kp_db.items_to_entries(items, attachments, warnings)

    @staticmethod
    def match_live_items(zip_items, zip_attachments, items, warnings):
        live_ids = Counter(item.get("id") for item in items if item.get("id"))
        zip_ids = Counter(item.get("id") for item in zip_items if item.get("id"))
        live_indices = {
            item["id"]: index
            for index, item in enumerate(items)
            if item.get("id") and live_ids[item["id"]] == 1
        }
        attachments = {}
        for zip_index, files in zip_attachments.items():
            item_id = zip_items[zip_index].get("id")
            if not item_id or zip_ids[item_id] != 1 or item_id not in live_indices:
                warnings.add("Some ZIP attachments could not be matched by item ID.")
                continue
            attachments[live_indices[item_id]] = files

        if any(
            not item.get("id")
            or item["id"] not in live_indices
            or zip_ids[item["id"]] != 1
            for item in zip_items
        ):
            warnings.add("Some ZIP items could not be matched to the live vault.")
        return attachments

    @staticmethod
    def verify_live_metadata(items, attachments, warnings):
        for index, item in enumerate(items):
            if "attachments" not in item:
                warnings.add("Some live attachment metadata could not be verified.")
                continue
            live_attachments = item.get("attachments") or []
            if not isinstance(live_attachments, list) or any(
                not isinstance(attachment, dict)
                or not isinstance(attachment.get("fileName"), str)
                for attachment in live_attachments
            ):
                warnings.add("Some live attachment metadata could not be verified.")
                continue
            expected = Counter(
                attachment["fileName"] for attachment in live_attachments
            )
            actual = Counter(name for _, _, name in attachments.get(index, []))
            if expected != actual:
                warnings.add(
                    "Some live vault attachments were not found in the ZIP export."
                )


def validate_patch_output(patch_path, output_path):
    if not patch_path:
        return
    patch_path = os.path.expanduser(patch_path)
    output_path = os.path.expanduser(output_path)
    same_path = os.path.realpath(patch_path) == os.path.realpath(output_path)
    if not same_path:
        try:
            same_path = os.path.samefile(patch_path, output_path)
        except FileNotFoundError:
            pass
    if same_path:
        print("Patch and output must be different files.", file=sys.stderr)
        sys.exit(1)


def convert(params):
    """Main entrypoint for the script"""

    validate_patch_output(params.get("patch"), params["output"])

    if params.get("input") == "-" and params.get("sync"):
        print("Cannot use --sync with stdin input.", file=sys.stderr)
        sys.exit(1)

    input_path = params.get("input")
    if (
        params.get("include_attachments")
        and input_path is not None
        and (
            input_path == "-" or not zipfile.is_zipfile(os.path.expanduser(input_path))
        )
    ):
        print("--include-attachments requires a ZIP input file.", file=sys.stderr)
        sys.exit(1)

    password_from_env = False
    bitwarden_pass = (
        os.environ["BITWARDEN_PASS"] if "BITWARDEN_PASS" in os.environ else None
    )
    bw_password = os.environ["BW_PASSWORD"] if "BW_PASSWORD" in os.environ else None
    if bitwarden_pass is not None and bw_password is not None:
        if bitwarden_pass != bw_password:
            print(
                "BITWARDEN_PASS and BW_PASSWORD are both set and differ.",
                file=sys.stderr,
            )
            sys.exit(1)
        password = bitwarden_pass
        password_from_env = True
    elif bitwarden_pass is not None:
        password = bitwarden_pass
        password_from_env = True
    elif bw_password is not None:
        password = bw_password
        password_from_env = True
    elif os.environ.get("BW_EMAIL"):
        print(
            "Set BITWARDEN_PASS or BW_PASSWORD to log in with BW_EMAIL.",
            file=sys.stderr,
        )
        sys.exit(1)
    else:
        try:
            password = getpass.getpass("Master Password: ")
        except EOFError:
            print(
                "No master password. Set BITWARDEN_PASS or BW_PASSWORD.",
                file=sys.stderr,
            )
            sys.exit(1)

    kp_password = password
    if os.environ.get("KP_PASSWORD"):
        kp_password = os.environ["KP_PASSWORD"]

    print("")

    kp_db = KeePassConvert(params["output"], kp_password)
    vault = VaultJsonParser.parse_input_json(params["input"])
    bw_vault = Bitwarden(vault or None, password)

    if params.get("input") is None:
        email = os.environ.get("BW_EMAIL")
        if email and password_from_env:
            bw_vault.login(email)
        print("Unlocking vault...")
        bw_vault.unlock_and_get_session()

    if params["sync"] is True:
        print("Syncing vault...")
        bw_vault.sync()

    warnings = set()
    print("Fetching folders...")
    folders = bw_vault.fetch_bitwarden_folders()
    kp_db.folders_to_groups(folders, warnings)

    print("Fetching items...")
    items = bw_vault.fetch_bitwarden_items()
    unread = VaultJsonParser.unread_json_keys(
        vault if vault is not None else {"folders": folders, "items": items}
    )
    if unread:
        warnings.add("Unread JSON keys: " + ", ".join(sorted(unread)))
    if (
        input_path
        and input_path != "-"
        and zipfile.is_zipfile(os.path.expanduser(input_path))
    ):
        ZipExport(input_path).import_local(
            kp_db, items, params.get("include_attachments", False), warnings, bw_vault
        )
    elif input_path is None and params.get("include_attachments"):
        ZipExport.import_live(kp_db, bw_vault, items, warnings)
    else:
        kp_db.items_to_entries(items, {}, warnings)

    print("")

    # --- Patch step ---
    patch_path = params.get("patch")
    if patch_path:
        patch_path = os.path.expanduser(patch_path)
        if not os.path.exists(patch_path):
            print(f"Patch file not found: {patch_path}", file=sys.stderr)
            sys.exit(1)

        patch_password_env = params.get("patch_password_env") or "PATCH_PASS"
        if patch_password_env in os.environ:
            patch_password = os.environ[patch_password_env]
        else:
            patch_password = getpass.getpass(
                f"Password for patch file ({os.path.basename(patch_path)}): "
            )

        print("")
        kp_db.apply_patch(patch_path, patch_password)
        print("")

    kp_db.save()

    if len(params["json"]) > 0:
        bw_vault.export_json(params["json"])

    if not params.get("include_attachments"):
        print(
            "Warning: attachments are not included; use --include-attachments "
            "with a live vault or ZIP export to import them.",
            file=sys.stderr,
        )
    for warning in sorted(warnings):
        print(f"Warning: {warning}", file=sys.stderr)
    if warnings:
        print("Warning: the KeePass database may have missing data.", file=sys.stderr)
    return 2 if warnings else 0


##
# Main
##


def build_parser():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "-i",
        "--input",
        required=False,
        help="Bitwarden unencrypted JSON or ZIP export. Use '-' for JSON on stdin.",
    )

    parser.add_argument("-o", "--output", required=True, help="Output kdbx file path")

    parser.add_argument(
        "-r",
        "--replace",
        required=False,
        type=bool,
        default=False,
        help="Ignore replace file warning",
    )

    parser.add_argument(
        "-j",
        "--json",
        required=False,
        type=str,
        default="",
        help="Export Bitwarden vault as a JSON file",
    )

    parser.add_argument(
        "-s",
        "--sync",
        required=False,
        default=False,
        action="store_true",
        help="Sync Bitwarden vault using cli",
    )

    parser.add_argument(
        "--include-attachments",
        action="store_true",
        help="Import attachments from a live vault or ZIP export (can be very large)",
    )

    parser.add_argument(
        "-p",
        "--patch",
        required=False,
        type=str,
        default=None,
        help=(
            "Path to a KeePass (.kdbx) patch file whose entries will be merged "
            "into the output. Entries that already exist (same group + title + username) "
            "are skipped. Password is read from the env var PATCH_PASS or prompted interactively."
        ),
    )

    parser.add_argument(
        "--patch-password-env",
        required=False,
        type=str,
        default="PATCH_PASS",
        dest="patch_password_env",
        help="Environment variable holding the patch kdbx password (default: PATCH_PASS)",
    )

    return parser


def main():
    args = build_parser().parse_args()

    validate_patch_output(args.patch, args.output)

    if args.replace is False and os.path.exists(os.path.expanduser(args.output)):
        res = input(f"Output file {args.output} exists. Replace? (n/Y)")
        if res not in ["Y", "y"]:
            sys.exit()

    sys.exit(convert(vars(args)))


if __name__ == "__main__":
    main()
