# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.1] - 2027-01-02
(Author: https://github.com/schlatter)
### Fixed
- Remove XML-incompatible control characters during conversion and warn about affected entries and folders.
- Keep nested folders with the same name under different parents separate.
- Avoid unread-key warnings for secure notes.

## [2.0.0] - 2027-01-01
### Added
- Import Bitwarden custom fields.
- Import attachments from unencrypted ZIP exports with `--include-attachments`.
- Use the Bitwarden CLI to help disambiguate attachment owners when necessary.
- Import password history into the primary KeePass entry and preserve unimportable records.
- Map item creation and revision dates to KeePass timestamps.
- Import live vault attachments with `--include-attachments` and preserve available attachment metadata.
- Preserve additional passkey metadata in protected custom properties.

### Changed
- Warn and exit with status 2 when input data cannot be imported, including unread JSON keys.
- Warn without changing the exit status when attachments are not requested.
- Ignore empty unread JSON values and standard CLI object markers.
- Ignore organization and collection associations, password revision dates, and reprompt settings.
- Suppress warnings for item IDs, favorite flags, and HTTP authentication settings.
- Warn when KeePassXC cannot use nonzero passkey counters; accept numeric and string zero without warning.
- Identify affected entries and passkeys in incomplete-passkey and counter warnings.
- Group ZIP export handling in `ZipExport` and simplify test fixtures without changing conversion behavior.

### Fixed
- Preserve attachments, entry history, historical attachments, and timestamps when applying a KeePass patch.
- Reject patch and output paths that refer to the same file to prevent overwriting the patch.

## [1.1.1] - 2026-12-26
### Added
- Support noninteractive Bitwarden login with `BW_EMAIL` and `BW_PASSWORD`.
- Allow setting a separate KeePass database password with `KP_PASSWORD`.

## [1.0.10] - 2026-10-13
### Fixed
- Ignore `b64:` and `b64.` prefixes when decoding passkey values.

## [1.0.9] - 2026-05-09
(Author: https://github.com/LouisFaure)
### Added
- Add passkey support

## [1.0.8] - 2026-04-28
### Changed
- Upgraded lxml to 6.1.0

## [1.0.7] - 2026-03-14
(Author: https://github.com/pauloliragtz, PR: https://github.com/k3karthic/bitwarden-to-keepass/pull/21)
### Added
- Add patch functionality to update an existing keepass vault with new entries from bitwarden.

### Fixed
- Fix pyproject.toml after uv upgrade (Author: https://github.com/pauloliragtz, PR: https://github.com/k3karthic/bitwarden-to-keepass/pull/21)

## [1.0.6] - 2026-03-14
### Changed
- Replaced poetry with uv

## [1.0.5] - 2026-01-04
### Changed
- Use session key instead of passing password as input to commands

## [1.0.4] - 2025-10-19
### Changed
- Change format of OTP in keepass vault is BitWarden only stores the secret (Author: https://github.com/fed1337)

## [1.0.3] - 2025-01-06
### Added
- Add support for SSH keys (item type 5).
- Add support for reading JSON from stdin via the `-` argument.

## [1.0.2] - 2025-01-05
- Handle vault with no folders

## [1.0.1] - 2024-03-10
- Update dependencies
- Add check for null group

## [1.0.0] - 2023-05-20
- Support TOTP
- Migrate from setup.py to pyproject.toml

## [0.1.9] - 2023-04-23
- Handle null uri field

## [0.1.8] - 2022-05-05
- Sync argument no longer requires a boolean value

## [0.1.7] - 2022-05-02
- Bugfix - support for installing using pip

## [0.1.6] - 2022-04-16
- Added option to sync the vault before export
- Added option to export the vault as an unencrypted json file

## [0.1.5] - 2022-02-07
- Renamed executable to bw2kp when installed via pip or setup.py
- Added setup.py

## [0.1.4] - 2021-12-05
- Project reorganization
### Added
- Support for different Bitwarden entry types (login, card, identity, secure note)

## [0.1.3] - 2021-12-05
### Added
- Resolve duplicate entries by adding a suffix to the title.

## [0.1.2] - 2021-11-28
### Added
- Support for using a local json export of bitwarden vault.

## [0.1.1] - 2021-11-21
### Added
- Support for specifying master password in environment variable BITWARDEN_PASS.

## [0.1.0] - 2021-07-09
Initial Release
