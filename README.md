# Convert BitWarden Vault to KeePass Database (kdbx)

Python script to convert a [BitWarden][1] Vault into a [KeePass][2] Database (kdbx).

## Design

The script reads a BitWarden vault (either remote or a local unencrypted
Bitwarden JSON or ZIP export).

Folder structure is imported as well as all four [Bitwarden item types][4].
Custom fields are imported as KeePass custom properties, with hidden fields
protected. Linked fields are stored as data rather than live links: the JSON
includes the original linked ID, a target name for username or password, and
the original value when it is not null.

### Drawbacks

BitWarden supports many URLs for an entry while [PyKeePass][5] only supports a
single URL. The script only copies the first URL into the KeePass database. The
rest are copied into the `notes` field. likewise, for any bitwarden `card` or
`identity` type entries, the fields (with labels) will be imported into the
`notes` field.

Pykeepass [requires entries to have a unique title and username combination][6].
The script adds a suffix to the title (e.g, `name (1)`, `name (2)`) in case of a
collision.

## Code Mirrors

* GitHub: [github.com/k3karthic/bitwarden-to-keepass](https://github.com/k3karthic/bitwarden-to-keepass/)
* Codeberg: [codeberg.org/k3karthic/bitwarden-to-keepass](https://codeberg.org/k3karthic/bitwarden-to-keepass/)

## Requirements

Software required to run the script,

* Python 3.10+
* [BitWarden CLI][3]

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
* `--include-attachments` import attachments from a ZIP export (opt-in; attachments can be up to 500 MB each)

Attachments are matched to items by their names in the ZIP export. When names
are ambiguous, the script queries `bw get item` by item ID and compares the
live attachment filenames. This requires an installed Bitwarden CLI and a
valid `BW_SESSION`; it does not unlock or log in automatically. The live vault
must still match the export. Attachments that cannot be matched uniquely are
not imported. JSON exports and remote vault access do not provide attachment
contents.

Without `--include-attachments`, the script warns that attachments are omitted,
but this warning alone does not affect the exit status. The flag requires a ZIP
input, not a JSON file or JSON on stdin.

The database is saved even if other data is not imported. In that case the
script prints warnings to standard error and exits with status 2. Unread JSON
keys are reported by path, without their values.

You need to provide your password only once at the start. The password for the
Keepass database will be the same as your Bitwarden password, if not overridden with `KP_PASSWORD`.

![screenshot of run](assets/screenshot.png)

[![asciicast](https://asciinema.org/a/586109.svg)](https://asciinema.org/a/586109)

### Non-Interactive

The BitWarden password can be set in `BITWARDEN_PASS` or `BW_PASSWORD`.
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

You can use a local JSON or ZIP export (unencrypted) of the BitWarden vault.
[Instructions for exporting a vault][7].

    $ bw2kp -i <path to vault json> -o <path to output kdbx>
    $ bw2kp -i <path to vault zip> --include-attachments -o <path to output kdbx>

## Testing

Run unit tests using the following command,

    $ python -m unittest

[1]: https://bitwarden.com/ "Bitwarden.com"
[2]: https://keepass.info/ "Keepass"
[3]: https://bitwarden.com/help/article/cli/ "Bitwarden CLI"
[4]: https://bitwarden.com/help/article/cli/#enums "Bitwarden Item Types"
[5]: https://github.com/libkeepass/pykeepass#adding-entries "Pykeepass Adding Entries"
[6]: https://github.com/libkeepass/pykeepass/blob/master/pykeepass/pykeepass.py#l612 "Pykeepass Unique Entries"
[7]: https://bitwarden.com/help/article/export-your-data/ "Bitwarden Export"
