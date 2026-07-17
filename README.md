# sops-pass

A transparent wrapper that emulates standard `pass` (password-store) commands using a SOPS-encrypted YAML file backend.

## Configuration

* `SOPS_PASS_FILE`: Path to the SOPS-encrypted YAML file. Defaults to `/etc/nixos/secrets/passwords.enc.yaml`.
* `SOPS_AGE_KEY_FILE`: Age key used to decrypt the SOPS file (falls back to `/etc/nixos/secrets/identities/yubikey-5c.txt` and other standard system paths if not set).

## Commands Emulated

* `pass` or `pass list`: Display all passwords in a tree structure.
* `pass show [-c|--clip] <path>`: Show the password (or copy the first line to clipboard using Wayland/X11 clipboards).
* `pass insert [-m|--multiline] [-f|--force] <path>`: Add a password interactively.
* `pass generate [-n|--no-symbols] [-c|--clip] [-f|--force] <path> [length]`: Generate a random password.
* `pass rm [-f|--force] [-r|--recursive] <path>`: Remove an entry or directory.
* `pass edit <path>`: Decrypt, edit in `$EDITOR`, and re-encrypt in-place.
* `pass otp <path>`: Generate a 6-digit TOTP token if the entry contains a standard `otpauth://` URI.

## Nix Usage

### Run directly
```bash
nix run github:yourusername/sops-pass -- show google.com/swb1998@gmail.com
```

### Dev shell
```bash
nix develop
python3 pass.py
```
