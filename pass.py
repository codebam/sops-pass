import hashlib
import locale
import os
import sys
import subprocess
import shlex
import threading
import yaml
import secrets
import string
import getpass
import tempfile
import json
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

# Ensure SOPS_AGE_KEY_FILE is set if no age key env vars are set and a known key file exists
if (
    not os.environ.get("SOPS_AGE_KEY_FILE")
    and not os.environ.get("SOPS_AGE_KEY")
    and not os.environ.get("SOPS_AGE_KEY_CMD")
):
    for key_path in [
        "/etc/nixos/secrets/identities/yubikey-5c.txt",
        "/etc/nixos/secrets/identities/yubikey-5c-nfc.txt",
        "/persistent/var/lib/sops-nix/key.txt",
        "/var/lib/sops-nix/key.txt"
    ]:
        if os.path.isfile(key_path) and os.access(key_path, os.R_OK):
            os.environ["SOPS_AGE_KEY_FILE"] = key_path
            break

# Configurable SOPS file path
SOPS_FILE = os.environ.get("SOPS_PASS_FILE") or "/etc/nixos/secrets/passwords.enc.yaml"

_MISSING = object()
CLIPBOARD_CLEAR_DELAY_SECONDS = 30


def parse_path(path):
    return [p for p in path.split("/") if p]


def format_value(val):
    return "" if val is None else str(val)


def check_plaintext_fallback():
    if os.environ.get("SOPS_PASS_ALLOW_PLAINTEXT") != "1":
        print(
            f"Error: {SOPS_FILE} has no valid SOPS metadata; refusing to use it as a plaintext password store. "
            "Set SOPS_PASS_ALLOW_PLAINTEXT=*** to allow this explicitly.",
            file=sys.stderr,
        )
        sys.exit(1)
    print(
        f"WARNING: {SOPS_FILE} has no valid SOPS metadata; using it as a plaintext password store "
        "because SOPS_PASS_ALLOW_PLAINTEXT=*** is set.",
        file=sys.stderr,
    )


def load_passwords():
    if not os.path.exists(SOPS_FILE):
        return {}
    try:
        res = subprocess.run(["sops", "-d", SOPS_FILE], capture_output=True, text=True, check=True)
        data = yaml.safe_load(res.stdout)
    except subprocess.CalledProcessError as e:
        if "sops metadata not found" in e.stderr:
            check_plaintext_fallback()
            try:
                with open(SOPS_FILE, "r") as f:
                    data = yaml.safe_load(f)
            except Exception as yaml_err:
                print(f"Error loading YAML: {yaml_err}", file=sys.stderr)
                sys.exit(1)
        else:
            print(f"Error decrypting passwords: {e.stderr}", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        print(f"Error loading passwords: {e}", file=sys.stderr)
        sys.exit(1)

    if data is None:
        return {}
    if not isinstance(data, dict):
        print("Error: Password store root must be a YAML mapping.", file=sys.stderr)
        sys.exit(1)
    return data


def find_sops_config(sops_file):
    curr = os.path.abspath(os.path.dirname(sops_file))
    while True:
        candidate = os.path.join(curr, ".sops.yaml")
        if os.path.exists(candidate):
            return candidate
        parent = os.path.dirname(curr)
        if parent == curr:
            break
        curr = parent
    return None


def get_sops_age_recipient():
    env_recipients = os.environ.get("SOPS_AGE_RECIPIENTS")
    if env_recipients:
        return env_recipients
    key_file = os.environ.get("SOPS_AGE_KEY_FILE")
    if key_file and os.path.exists(key_file):
        recipients = []
        try:
            with open(key_file, "r") as f:
                for line in f:
                    lower = line.lower()
                    if "public key:" in lower or "recipient:" in lower:
                        candidate = line.split(":", 1)[1].strip()
                        if candidate and candidate not in recipients:
                            recipients.append(candidate)
        except Exception:
            pass
        if recipients:
            return ",".join(recipients)
        try:
            res = subprocess.run(["age-keygen", "-y", key_file], capture_output=True, text=True, check=True)
            derived = [line.strip() for line in res.stdout.splitlines() if line.strip()]
            if derived:
                return ",".join(derived)
        except Exception:
            pass
    return None


def build_sops_index(path_parts):
    segments = []
    for p in path_parts:
        if "[" in p or "]" in p or "\n" in p or "\r" in p:
            print(f"Error: Unsupported character in key name: {p!r}", file=sys.stderr)
            sys.exit(1)
        if '"' not in p:
            segments.append(f'["{p}"]')
        elif "'" not in p:
            segments.append(f"['{p}']")
        else:
            print(f"Error: Key name cannot contain both single and double quotes: {p!r}", file=sys.stderr)
            sys.exit(1)
    return "".join(segments)


def init_sops_file():
    abs_sops_file = os.path.abspath(SOPS_FILE)
    target_dir = os.path.dirname(abs_sops_file)
    if target_dir:
        os.makedirs(target_dir, exist_ok=True)
    try:
        config_path = find_sops_config(SOPS_FILE)
        cmd = ["sops"]
        if config_path:
            cmd += ["--config", config_path]
        cmd += ["encrypt"]
        if not config_path:
            recipient = get_sops_age_recipient()
            if recipient:
                cmd += ["--age", recipient]
        cmd += [
            "--input-type", "yaml",
            "--output-type", "yaml",
            "--filename-override", abs_sops_file,
            "--output", SOPS_FILE,
        ]
        subprocess.run(cmd, input="{}\n", capture_output=True, text=True, check=True)
    except Exception as e:
        err_msg = getattr(e, "stderr", str(e))
        print(f"Error initializing SOPS file: {err_msg}", file=sys.stderr)
        sys.exit(1)


def encrypt_plaintext_file():
    with open(SOPS_FILE, "r") as f:
        is_empty = not f.read().strip()
    if is_empty:
        init_sops_file()
        return
    config_path = find_sops_config(SOPS_FILE)
    enc_cmd = ["sops"]
    if config_path:
        enc_cmd += ["--config", config_path]
    enc_cmd += ["encrypt"]
    if not config_path:
        recipient = get_sops_age_recipient()
        if recipient:
            enc_cmd += ["--age", recipient]
    enc_cmd += ["--in-place", SOPS_FILE]
    subprocess.run(enc_cmd, capture_output=True, text=True, check=True)


def save_sops_key(path_parts, value):
    if not os.path.exists(SOPS_FILE) or os.path.getsize(SOPS_FILE) == 0:
        init_sops_file()
    index = build_sops_index(path_parts)
    config_path = find_sops_config(SOPS_FILE)
    cmd = ["sops"]
    if config_path:
        cmd += ["--config", config_path]
    cmd += ["set", "--value-stdin", SOPS_FILE, index]
    payload = json.dumps(value)
    try:
        subprocess.run(cmd, input=payload, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as e:
        if "sops metadata not found" in e.stderr:
            check_plaintext_fallback()
            try:
                encrypt_plaintext_file()
                subprocess.run(cmd, input=payload, capture_output=True, text=True, check=True)
            except Exception as retry_err:
                err_msg = getattr(retry_err, "stderr", str(retry_err))
                print(f"Error saving password: {err_msg}", file=sys.stderr)
                sys.exit(1)
        else:
            print(f"Error saving password: {e.stderr}", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        print(f"Error saving password: {e}", file=sys.stderr)
        sys.exit(1)


def unset_sops_key(data, path_parts):
    if not os.path.exists(SOPS_FILE):
        return
    parents = []
    curr = data
    for p in path_parts:
        if not isinstance(curr, dict) or p not in curr:
            return
        parents.append((curr, p))
        curr = curr[p]

    target_parts = list(path_parts)
    for i in range(len(parents) - 1, -1, -1):
        parent_dict, _ = parents[i]
        if len(parent_dict) == 1:
            if i > 0:
                target_parts.pop()
        else:
            break

    index = build_sops_index(target_parts)
    config_path = find_sops_config(SOPS_FILE)
    cmd = ["sops"]
    if config_path:
        cmd += ["--config", config_path]
    cmd += ["unset", SOPS_FILE, index]
    try:
        subprocess.run(cmd, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as e:
        if "sops metadata not found" in e.stderr:
            check_plaintext_fallback()
            try:
                encrypt_plaintext_file()
                subprocess.run(cmd, capture_output=True, text=True, check=True)
            except Exception as retry_err:
                err_msg = getattr(retry_err, "stderr", str(retry_err))
                print(f"Error removing key: {err_msg}", file=sys.stderr)
                sys.exit(1)
        else:
            print(f"Error removing key: {e.stderr}", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        print(f"Error removing key: {e}", file=sys.stderr)
        sys.exit(1)


def get_key(d, path_parts):
    curr = d
    for p in path_parts:
        if not isinstance(curr, dict) or p not in curr:
            return _MISSING
        curr = curr[p]
    return curr


def check_writable_path(data, parts, path):
    curr = data
    for i, p in enumerate(parts[:-1]):
        if not isinstance(curr, dict) or p not in curr:
            break
        if not isinstance(curr[p], dict):
            ancestor = "/".join(parts[: i + 1])
            print(f"Error: {ancestor} is not a directory.", file=sys.stderr)
            sys.exit(1)
        curr = curr[p]

    existing = get_key(data, parts)
    if isinstance(existing, dict):
        print(f"Error: {path} is a directory.", file=sys.stderr)
        sys.exit(1)
    return existing


def print_tree(d, prefix=""):
    if not isinstance(d, dict):
        return
    keys = sorted(d.keys(), key=lambda k: str(k))
    for i, k in enumerate(keys):
        is_last = (i == len(keys) - 1)
        connector = "└── " if is_last else "├── "
        print(f"{prefix}{connector}{k}")
        next_prefix = prefix + ("    " if is_last else "│   ")
        if isinstance(d[k], dict):
            print_tree(d[k], next_prefix)


def _clear_clipboard_if_unchanged(expected_digest):
    """Compare clipboard bytes before clearing; the check and clear are not atomic."""
    try:
        pasted = subprocess.run(
            ["wl-paste", "--no-newline"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except Exception as e:
        print(f"Warning: clipboard auto-clear could not read with wl-paste: {e}", file=sys.stderr)
        return

    matches = hashlib.sha256(pasted.stdout).digest() == expected_digest
    del pasted
    if not matches:
        return

    try:
        subprocess.run(
            ["wl-copy", "--clear"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception as e:
        print(f"Warning: clipboard auto-clear failed with wl-copy: {e}", file=sys.stderr)


def _schedule_clipboard_clear(text_to_copy):
    # Retain only a digest in the timer, not the password itself.
    encoding = locale.getpreferredencoding(False)
    expected_digest = hashlib.sha256(text_to_copy.encode(encoding)).digest()
    timer = threading.Timer(
        CLIPBOARD_CLEAR_DELAY_SECONDS,
        _clear_clipboard_if_unchanged,
        args=(expected_digest,),
    )
    # A non-daemon timer lets the one-shot CLI live long enough to perform the clear.
    timer.daemon = False
    timer.start()


def copy_to_clipboard(text):
    # Strip trailing newline for clipboard comfort
    lines = format_value(text).splitlines()
    text_to_copy = lines[0] if lines else ""
    for cmd in [["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]]:
        try:
            subprocess.run(cmd, input=text_to_copy, text=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if cmd[0] == "wl-copy":
                try:
                    _schedule_clipboard_clear(text_to_copy)
                except Exception as e:
                    print(f"Warning: could not schedule clipboard auto-clear: {e}", file=sys.stderr)
            print("Copied first line of password to clipboard.")
            return True
        except Exception:
            continue
    print("Failed to copy to clipboard (wl-copy/xclip/xsel not available).", file=sys.stderr)
    return False


def show_command(path, clip=False):
    data = load_passwords()
    parts = parse_path(path)
    if not parts:
        print("Password Store")
        print_tree(data)
        return

    val = get_key(data, parts)
    if val is _MISSING:
        print(f"Error: {path} is not in the password store.", file=sys.stderr)
        sys.exit(1)

    if isinstance(val, dict):
        print("/".join(parts))
        print_tree(val)
    else:
        text = format_value(val)
        if clip:
            if not copy_to_clipboard(text):
                sys.exit(1)
        else:
            sys.stdout.write(text)
            if not text.endswith("\n"):
                sys.stdout.write("\n")


def insert_command(path, multiline=False, force=False):
    parts = parse_path(path)
    if not parts:
        print("Error: invalid path.", file=sys.stderr)
        sys.exit(1)

    data = load_passwords()
    existing = check_writable_path(data, parts, path)

    if existing is not _MISSING and not force:
        ans = input(f"An entry already exists for {path}. Overwrite it? [y/N] ")
        if ans.lower() not in ["y", "yes"]:
            print("Cancelled.")
            return

    if multiline:
        print("Enter contents of password (Ctrl-D or Ctrl-Z to finish):")
        val = sys.stdin.read()
    else:
        p1 = getpass.getpass(f"Enter password for {path}: ")
        p2 = getpass.getpass(f"Retype password for {path}: ")
        if p1 != p2:
            print("Error: Passwords do not match.", file=sys.stderr)
            sys.exit(1)
        val = p1

    save_sops_key(parts, val)
    print(f"Inserted entry for {path}")


def generate_command(path, length=25, no_symbols=False, clip=False, force=False):
    parts = parse_path(path)
    if not parts:
        print("Error: invalid path.", file=sys.stderr)
        sys.exit(1)
    if length <= 0:
        print("Error: password length must be a positive integer.", file=sys.stderr)
        sys.exit(1)

    data = load_passwords()
    existing = check_writable_path(data, parts, path)

    if existing is not _MISSING and not force:
        ans = input(f"An entry already exists for {path}. Overwrite it? [y/N] ")
        if ans.lower() not in ["y", "yes"]:
            print("Cancelled.")
            return

    chars = string.ascii_letters + string.digits
    if not no_symbols:
        chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"
    password = "".join(secrets.choice(chars) for _ in range(length))

    save_sops_key(parts, password)
    print(f"Generated password for {path}")
    if clip:
        if not copy_to_clipboard(password):
            sys.exit(1)
    else:
        print(password)


def rm_command(path, recursive=False, force=False):
    parts = parse_path(path)
    if not parts:
        print("Error: invalid path.", file=sys.stderr)
        sys.exit(1)

    data = load_passwords()
    val = get_key(data, parts)

    if val is _MISSING:
        print(f"Error: {path} is not in the password store.", file=sys.stderr)
        sys.exit(1)

    if isinstance(val, dict) and not recursive:
        print(f"Error: {path} is a directory. Use recursive option to remove.", file=sys.stderr)
        sys.exit(1)

    if not force:
        ans = input(f"Are you sure you want to delete {path}? [y/N] ")
        if ans.lower() not in ["y", "yes"]:
            print("Cancelled.")
            return

    unset_sops_key(data, parts)
    print(f"Removed {path}")


def edit_command(path):
    parts = parse_path(path)
    if not parts:
        print("Error: invalid path.", file=sys.stderr)
        sys.exit(1)

    data = load_passwords()
    val = check_writable_path(data, parts, path)
    initial_content = "" if val is _MISSING else format_value(val)

    editor_str = os.environ.get("EDITOR") or "hx"
    try:
        editor_cmd = shlex.split(editor_str)
    except ValueError as e:
        print(f"Error parsing EDITOR command: {e}", file=sys.stderr)
        sys.exit(1)
    if not editor_cmd:
        editor_cmd = ["hx"]

    tmp_dir = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    temp_dir = tempfile.mkdtemp(prefix="sops-pass-", dir=tmp_dir)
    temp_name = None
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    def open_temp_no_follow(flags):
        if temp_name is None:
            raise OSError("Temporary edit file has not been created")
        if not nofollow and os.path.islink(temp_name):
            raise OSError("Refusing to follow a symbolic link")
        return os.open(temp_name, flags | nofollow)

    try:
        os.chmod(temp_dir, 0o700)
        fd, temp_name = tempfile.mkstemp(dir=temp_dir, suffix=".tmp")
        with os.fdopen(fd, "w+") as tf:
            os.fchmod(tf.fileno(), 0o600)
            tf.write(initial_content)

        try:
            subprocess.run(editor_cmd + [temp_name], check=True)
        except FileNotFoundError:
            print(f"Error: Editor not found: {editor_cmd[0]}", file=sys.stderr)
            sys.exit(1)
        except subprocess.CalledProcessError as e:
            print(f"Error: Editor exited with status {e.returncode}.", file=sys.stderr)
            sys.exit(1)

        try:
            fd = open_temp_no_follow(os.O_RDONLY)
            with os.fdopen(fd, "r") as tf:
                new_content = tf.read()
        except OSError as e:
            print(f"Error reading temporary edit file safely: {e}", file=sys.stderr)
            sys.exit(1)

        if new_content != initial_content:
            save_sops_key(parts, new_content)
            print(f"Updated {path}")
        else:
            print("No changes made.")
    finally:
        if temp_name is not None:
            try:
                fd = open_temp_no_follow(os.O_WRONLY)
                try:
                    remaining = os.fstat(fd).st_size
                    os.lseek(fd, 0, os.SEEK_SET)
                    zeroes = b"\0" * (64 * 1024)
                    while remaining:
                        written = os.write(fd, zeroes[: min(remaining, len(zeroes))])
                        if written == 0:
                            raise OSError("Could not zero temporary edit file")
                        remaining -= written
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        try:
            os.rmdir(temp_dir)
        except OSError:
            pass


def otp_command(path):
    import pyotp

    parts = parse_path(path)
    if not parts:
        print("Error: invalid path.", file=sys.stderr)
        sys.exit(1)

    data = load_passwords()
    val = get_key(data, parts)

    if val is _MISSING:
        print(f"Error: {path} is not in the password store.", file=sys.stderr)
        sys.exit(1)

    if isinstance(val, dict):
        print(f"Error: {path} is a directory.", file=sys.stderr)
        sys.exit(1)

    # Search lines for otpauth://
    for line in format_value(val).splitlines():
        stripped = line.strip()
        if stripped.startswith("otpauth://"):
            url = urlparse(stripped)
            otp_type = url.netloc.lower()
            if otp_type != "totp":
                print(f"Error: Unsupported OTP type '{otp_type}' (only TOTP is supported).", file=sys.stderr)
                sys.exit(1)
            params = []
            has_secret = False
            for k, v in parse_qsl(url.query, keep_blank_values=True):
                kl = k.lower()
                if kl == "secret":
                    v = v.replace(" ", "").upper()
                    if v:
                        has_secret = True
                elif kl == "algorithm":
                    v = v.upper()
                params.append((k, v))
            if not has_secret:
                continue
            normalized_uri = urlunparse(url._replace(query=urlencode(params)))
            try:
                totp = pyotp.parse_uri(normalized_uri)
                if not isinstance(totp, pyotp.TOTP):
                    print("Error: Only TOTP URIs are supported.", file=sys.stderr)
                    sys.exit(1)
                print(totp.now())
                return
            except Exception as e:
                print(f"Error generating TOTP: {e}", file=sys.stderr)
                sys.exit(1)
    print("Error: No OTP secret found in this entry.", file=sys.stderr)
    sys.exit(1)


def print_help():
    help_text = """sops-pass: A pass (password-store) migration wrapper using SOPS
Usage:
    pass [show] [-c|--clip] [path]
        Show or copy a password.
    pass insert [-m|--multiline] [-f|--force] [path]
        Insert a new password.
    pass generate [-n|--no-symbols] [-c|--clip] [-f|--force] [path] [length]
        Generate a random password.
    pass rm [-f|--force] [-r|--recursive] [path]
        Remove a password or directory.
    pass edit [path]
        Edit a password using $EDITOR.
    pass otp [path]
        Generate a TOTP token if the entry contains an otpauth:// URI.
    pass ls|list [path]
        List passwords.
"""
    print(help_text)


def parse_args(argv, flag_map):
    """Parse boolean short/long flags (including combined short flags like -rf) and positional args."""
    flags = {name: False for name in set(flag_map.values())}
    positionals = []
    end_of_flags = False

    for arg in argv:
        if end_of_flags:
            positionals.append(arg)
            continue
        if arg == "--":
            end_of_flags = True
            continue
        if arg in ("-h", "--help"):
            print_help()
            sys.exit(0)
        if arg.startswith("--"):
            name = flag_map.get(arg)
            if name is None:
                print(f"Error: Unknown option: {arg}", file=sys.stderr)
                sys.exit(1)
            flags[name] = True
        elif arg.startswith("-") and len(arg) > 1:
            for ch in arg[1:]:
                opt = f"-{ch}"
                if opt == "-h":
                    print_help()
                    sys.exit(0)
                name = flag_map.get(opt)
                if name is None:
                    print(f"Error: Unknown option: {opt}", file=sys.stderr)
                    sys.exit(1)
                flags[name] = True
        else:
            positionals.append(arg)

    return flags, positionals


def main():
    args = sys.argv[1:]
    if not args:
        show_command("")
        return

    cmd = args[0]

    if cmd in ["-h", "--help", "help"]:
        print_help()
        return

    # Default to show if first arg is not a known command
    if cmd not in ["show", "insert", "generate", "rm", "remove", "edit", "otp", "ls", "list"]:
        flags, positionals = parse_args(args, {"-c": "clip", "--clip": "clip"})
        if len(positionals) > 1:
            print(f"Error: Unexpected argument: {positionals[1]}", file=sys.stderr)
            sys.exit(1)
        path = positionals[0] if positionals else ""
        show_command(path, clip=flags["clip"])
        return

    rest = args[1:]

    if cmd == "show":
        flags, positionals = parse_args(rest, {"-c": "clip", "--clip": "clip"})
        if len(positionals) > 1:
            print(f"Error: Unexpected argument: {positionals[1]}", file=sys.stderr)
            sys.exit(1)
        path = positionals[0] if positionals else ""
        show_command(path, clip=flags["clip"])

    elif cmd in ["ls", "list"]:
        _, positionals = parse_args(rest, {})
        if len(positionals) > 1:
            print(f"Error: Unexpected argument: {positionals[1]}", file=sys.stderr)
            sys.exit(1)
        path = positionals[0] if positionals else ""
        show_command(path)

    elif cmd == "insert":
        flags, positionals = parse_args(
            rest,
            {"-m": "multiline", "--multiline": "multiline", "-f": "force", "--force": "force"},
        )
        if not positionals:
            print("Error: path required.", file=sys.stderr)
            sys.exit(1)
        if len(positionals) > 1:
            print(f"Error: Unexpected argument: {positionals[1]}", file=sys.stderr)
            sys.exit(1)
        insert_command(positionals[0], multiline=flags["multiline"], force=flags["force"])

    elif cmd == "generate":
        flags, positionals = parse_args(
            rest,
            {
                "-n": "no_symbols",
                "--no-symbols": "no_symbols",
                "-c": "clip",
                "--clip": "clip",
                "-f": "force",
                "--force": "force",
            },
        )
        if not positionals:
            print("Error: path required.", file=sys.stderr)
            sys.exit(1)
        if len(positionals) > 2:
            print(f"Error: Unexpected argument: {positionals[2]}", file=sys.stderr)
            sys.exit(1)
        path = positionals[0]
        length = 25
        if len(positionals) == 2:
            try:
                length = int(positionals[1])
            except ValueError:
                print(f"Error: Invalid password length: {positionals[1]}", file=sys.stderr)
                sys.exit(1)
        generate_command(
            path,
            length=length,
            no_symbols=flags["no_symbols"],
            clip=flags["clip"],
            force=flags["force"],
        )

    elif cmd in ["rm", "remove"]:
        flags, positionals = parse_args(
            rest,
            {"-r": "recursive", "--recursive": "recursive", "-f": "force", "--force": "force"},
        )
        if not positionals:
            print("Error: path required.", file=sys.stderr)
            sys.exit(1)
        if len(positionals) > 1:
            print(f"Error: Unexpected argument: {positionals[1]}", file=sys.stderr)
            sys.exit(1)
        rm_command(positionals[0], recursive=flags["recursive"], force=flags["force"])

    elif cmd == "edit":
        _, positionals = parse_args(rest, {})
        if not positionals:
            print("Error: path required.", file=sys.stderr)
            sys.exit(1)
        if len(positionals) > 1:
            print(f"Error: Unexpected argument: {positionals[1]}", file=sys.stderr)
            sys.exit(1)
        edit_command(positionals[0])

    elif cmd == "otp":
        _, positionals = parse_args(rest, {})
        if not positionals:
            print("Error: path required.", file=sys.stderr)
            sys.exit(1)
        if len(positionals) > 1:
            print(f"Error: Unexpected argument: {positionals[1]}", file=sys.stderr)
            sys.exit(1)
        otp_command(positionals[0])


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)
