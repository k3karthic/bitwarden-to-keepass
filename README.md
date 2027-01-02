# Convert Bitwarden Vault to KeePass Database (kdbx)

Python script to convert a [Bitwarden][1] Vault into a [KeePass][2] Database (kdbx).

## Design

The script reads a Bitwarden vault (either remote or a local unencrypted
Bitwarden JSON or ZIP export).

Folder structure is imported as well as all four [Bitwarden item types][4].
Custom fields are imported as KeePass custom properties, with hidden fields
protected. Linked fields are stored as data rather than live links: the JSON
includes the original linked ID, a target name for username or password, and
the original value when it is not null.

Additional passkey fields are preserved as protected custom properties prefixed
with `BITWARDEN_PASSKEY_`; their values are JSON-encoded. KeePassXC does not use
this metadata for authentication, including nonzero signature counters. Passkey
warnings identify the entry, passkey position, and relying party when available.

Bitwarden password history is imported into KeePass entry history. Historical
snapshots use the current entry's other fields and the last-used date at
whole-second precision; additional history metadata is not retained. Records
that cannot be imported are retained in a protected custom property and produce
a warning. When an item has multiple passkeys, history is stored only on its
primary entry, not on entries created for additional passkeys.

Item creation and revision dates are mapped to KeePass creation and modification
times at whole-second precision, normalized to UTC. Invalid timestamps are not
retained and produce a warning.

`ZipExport` handles ZIP vault reading, attachment matching, and live item ID
reconciliation. Live ZIP exports remain available until attachments are
imported, then their temporary directory is removed.

### Drawbacks

Bitwarden supports many URLs for an entry while [PyKeePass][5] only supports a
single URL. The script only copies the first URL into the KeePass database. The
rest are copied into the `notes` field. likewise, for any bitwarden `card` or
`identity` type entries, the fields (with labels) will be imported into the
`notes` field.

Bitwarden shared-vault collections are distinct from personal folders; their
membership and sharing permissions are not recreated as KeePass groups.
Collection membership and organization associations are discarded without a
warning, as are password revision dates and Bitwarden reprompt settings.
Item IDs, favorite flags, and HTTP authentication settings are not retained;
item IDs may still be used to match attachments during import.

Pykeepass [requires entries to have a unique title and username combination][6].
The script adds a suffix to the title (e.g, `name (1)`, `name (2)`) in case of a
collision.

## Code Mirrors

* GitHub: [github.com/k3karthic/bitwarden-to-keepass](https://github.com/k3karthic/bitwarden-to-keepass/)
* Codeberg: [codeberg.org/k3karthic/bitwarden-to-keepass](https://codeberg.org/k3karthic/bitwarden-to-keepass/)

## Requirements

Software required to run the script,

* Python 3.10+
* [Bitwarden CLI][3]

## Installation

Download all of the files from this repository using either of the methods below,

1. Get a zip file of the latest release from
   the [GitHub Releases](https://github.com/k3karthic/bitwarden-to-keepass/releases)
   or [Codeberg Releases](https://github.com/k3karthic/bitwarden-to-keepass/releases) page.
2. Clone the repository using git.

Open a terminal and navigate to the folder with the downloaded files.

The script can be run as is, or installed using pip, venv and/or pipx. To avoid
any conflicts with other applications named `convert.py`, the script is named
`bw2kp` when installed via pip or setup.py.

1. Install the script (including dependencies) to ~/.local/bin/bw2kp:
   (RECOMMENDED)

```
    $ pip install --user .
    $ bw2kp -o bitwarden.kdbx
```   

OR

2. Install into a venv:

```
    $ python -m venv .venv
    $ source .venv/bin/activate
    $ pip install .
    $ deactivate
    $ .venv/bin/bw2kp -o bitwarden.kdbx
```

OR

3. Install using uv:

```
    $ uv tool install .
    $ bw2kp -o bitwarden.kdbx
```

## Usage

```
   $ bw2kp [-h] [-i INPUT FILE] [-r] -o OUTPUT FILE
```

OR (if not installed as tool but run from the bitwarden_to_keepass directory)

```
   $ convert.py [-h] [-i INPUT FILE] [-r] -o OUTPUT FILE
```

### Options

* `-i --input` input filename (unencrypted JSON or ZIP; `-` for JSON on stdin) (optional)
* `-o --output` output kdbx filename
* `-r --replace` don't ask before replacing output file if it exists (defaults to `False`)
* `-j --json` export vault as an unencrypted JSON
* `-s --sync` sync bitwarden vault before starting the export
* `--include-attachments` import attachments from a ZIP export or the live vault (opt-in; attachments can be up to 500 MB each)
* `-p --patch` merge entries from an existing KeePass database into the converted output; the patch and output must be different files

Attachments are matched to items by their names in the ZIP export. When names
are ambiguous, the script queries `bw get item` by item ID and compares the
live attachment filenames. This requires an installed Bitwarden CLI and a
valid `BW_SESSION` for local ZIP inputs; it does not unlock or log in
automatically in that case. The live vault must still match the export.
Attachments that cannot be matched uniquely are not imported.
When the input includes attachment metadata, it is retained as a protected,
JSON-encoded `BITWARDEN_ATTACHMENTS_METADATA` custom property. Some ZIP exports
contain no attachment metadata, only filenames and contents.

For a live vault, `--include-attachments` runs `bw export --format zip` and
temporarily stores the unencrypted export in a private temporary directory,
which is removed after import. ZIP exports may omit shared vault attachments;
the script warns if live attachment metadata does not match the ZIP.

Without `--include-attachments`, the script warns that attachments are omitted,
but this warning alone does not affect the exit status. If an input file is
provided, the flag requires ZIP rather than JSON or JSON on stdin.

The database is saved even if other data is not imported. In that case the
script prints warnings to standard error and exits with status 2. Unread JSON
keys with non-empty values are reported by path, without their values. Null,
empty strings, arrays, and objects are ignored; `false` and `0` are reported.

You need to provide your password only once at the start. The password for the
Keepass database will be the same as your Bitwarden password, if not overridden with `KP_PASSWORD`.

![screenshot of run](assets/screenshot.png)

[![asciicast](https://asciinema.org/a/586109.svg)](https://asciinema.org/a/586109)

### Non-Interactive

The Bitwarden password can be set in `BITWARDEN_PASS` or `BW_PASSWORD`.
Set one of them. If both are set, they must match. If `BW_EMAIL` is set and
neither password variable is set, the script exits instead of prompting.
If `BW_EMAIL` is also set and the CLI is logged out, the script runs `bw login`. A failed login exits.
The script then runs `bw unlock --passwordenv BW_PASSWORD`. Without `BW_EMAIL`,
it only unlocks with the password provided.

```
$ BITWARDEN_PASS="<password>" bw2kp -o <path to output kdbx>
```

or

```
$ BW_PASSWORD="<password>" BW_EMAIL="email@example.com" bw2kp -s -r=True -o <path to output kdbx>
```

**Note:** `-r=False` still means that replace will happen as `bool("false") is True`,
omit if you don't want to replace the output file.

### Local File

You can use a local JSON or ZIP export (unencrypted) of the Bitwarden vault.
[Instructions for exporting a vault][7].

    $ bw2kp -i <path to vault json> -o <path to output kdbx>
    $ bw2kp -i <path to vault zip> --include-attachments -o <path to output kdbx>

## Testing

Run unit tests with the installed dependencies:

    $ python -m unittest

Or use uv:

    $ uv run python -m unittest

Conversion tests use isolated environments and temporary directories; live
Bitwarden CLI interactions are mocked.

[1]: https://bitwarden.com/ "Bitwarden.com"
[2]: https://keepass.info/ "Keepass"
[3]: https://bitwarden.com/help/article/cli/ "Bitwarden CLI"
[4]: https://bitwarden.com/help/article/cli/#enums "Bitwarden Item Types"
[5]: https://github.com/libkeepass/pykeepass#adding-entries "Pykeepass Adding Entries"
[6]: https://github.com/libkeepass/pykeepass/blob/master/pykeepass/pykeepass.py#l612 "Pykeepass Unique Entries"
[7]: https://bitwarden.com/help/article/export-your-data/ "Bitwarden Export"
