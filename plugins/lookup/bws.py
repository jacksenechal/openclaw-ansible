# -*- coding: utf-8 -*-
# Copyright (c) OpenClaw Contributors
# MIT License

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: bws
short_description: Fetch secrets from Bitwarden Secrets Manager (BWS)
version_added: "2.1.0"
author: OpenClaw Contributors
description:
  - Retrieves secret values from Bitwarden Secrets Manager using the C(bws) CLI.
  - Supports direct UUID lookup, C(secret/<uuid>) prefixed lookup, and C(key/<name>)
    lookup by exact secret key name.
  - Reads the BWS access token from the C(BWS_ACCESS_TOKEN) environment variable or
    from a token file (default C(~/.config/openclaw-bitwarden-sm/access-token)).
  - The C(bws) binary path defaults to C(/usr/local/bin/bws) but can be overridden
    via C(BWS_PATH) environment variable; the controller's C(PATH) is also checked.
notes:
  - This plugin runs on the Ansible controller, not on the managed host.
  - Secret values and access tokens are never written to Ansible logs.
  - When using C(no_log: true) on a task, Ansible will redact the returned value
    from all output automatically.
options:
  _terms:
    description:
      - One or more secret identifiers to look up.
      - C(<uuid>) — direct lookup via C(bws secret get <uuid>).
      - C(secret/<uuid>) — same with explicit prefix.
      - C(key/<name>) — lookup by exact secret key name via C(bws secret list).
    required: true
    type: list
    elements: str
"""

EXAMPLES = r"""
# Lookup by key name
- name: Set Tailscale auth key
  ansible.builtin.set_fact:
    tailscale_authkey: "{{ lookup('openclaw.installer.bws', 'key/tailscale-authkey') }}"

# Lookup by direct UUID
- name: Set secret by UUID
  ansible.builtin.set_fact:
    some_secret: "{{ lookup('openclaw.installer.bws', '1f770313-9b3e-4259-b03a-b40c008c7c9d') }}"

# Lookup by secret/ prefixed UUID
- name: Set secret with explicit prefix
  ansible.builtin.set_fact:
    some_secret: "{{ lookup('openclaw.installer.bws', 'secret/1f770313-9b3e-4259-b03a-b40c008c7c9d') }}"

# Use directly in a task with no_log
- name: Create file with secret content
  ansible.builtin.copy:
    content: "{{ lookup('openclaw.installer.bws', 'key/my-api-token') }}"
    dest: /etc/myapp/token
    mode: "0600"
  no_log: true
"""

RETURN = r"""
_raw:
  description:
    - A list containing the resolved secret value(s) as plain strings.
  type: list
  elements: str
"""

import json
import os
import re
import shutil
import subprocess

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display

display = Display()

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_DEFAULT_ACCESS_TOKEN_FILE = os.path.expanduser(
    "~/.config/openclaw-bitwarden-sm/access-token"
)
_DEFAULT_BWS_PATH = "/usr/local/bin/bws"


def _resolve_bws_binary() -> str:
    """Return the path to the bws binary.

    Checks (in order):
    1. BWS_PATH environment variable
    2. /usr/local/bin/bws (default)
    3. The controller's PATH via shutil.which
    """
    env_path = os.environ.get("BWS_PATH", "").strip()
    if env_path:
        display.vvv(f"bws lookup: using BWS_PATH override: {env_path}")
        return env_path

    if os.path.isfile(_DEFAULT_BWS_PATH) and os.access(_DEFAULT_BWS_PATH, os.X_OK):
        display.vvv(f"bws lookup: found bws at default path: {_DEFAULT_BWS_PATH}")
        return _DEFAULT_BWS_PATH

    which_path = shutil.which("bws")
    if which_path:
        display.vvv(f"bws lookup: found bws on PATH: {which_path}")
        return which_path

    raise AnsibleError(
        "Bitwarden Secrets Manager CLI (bws) not found. "
        f"Expected at '{_DEFAULT_BWS_PATH}', not present on PATH, and BWS_PATH is not set. "
        "Install bws or set BWS_PATH to its location."
    )


def _load_access_token() -> str:
    """Return the BWS access token.

    Precedence:
    1. BWS_ACCESS_TOKEN environment variable
    2. File at BWS_ACCESS_TOKEN_FILE env var (default: ~/.config/openclaw-bitwarden-sm/access-token)
    """
    env_token = os.environ.get("BWS_ACCESS_TOKEN", "").strip()
    if env_token:
        display.vvv("bws lookup: using access token from BWS_ACCESS_TOKEN env var")
        return env_token

    token_file = os.environ.get("BWS_ACCESS_TOKEN_FILE", "").strip()
    if not token_file:
        token_file = _DEFAULT_ACCESS_TOKEN_FILE

    display.vvv(f"bws lookup: reading access token from file: {token_file}")

    if not os.path.isfile(token_file):
        raise AnsibleError(
            f"BWS access token not available. "
            f"Set BWS_ACCESS_TOKEN env var or create the token file at '{token_file}' "
            f"(override path with BWS_ACCESS_TOKEN_FILE)."
        )

    try:
        with open(token_file, encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError as exc:
        raise AnsibleError(
            f"Unable to read BWS access token file '{token_file}': {exc}"
        ) from exc

    if not token:
        raise AnsibleError(
            f"BWS access token file '{token_file}' is empty. "
            "Populate it with a valid Bitwarden Secrets Manager access token."
        )

    return token


def _build_env(token: str) -> dict:
    """Build a clean subprocess environment for the bws CLI.

    Passes through only the variables bws actually needs; the access token is
    injected explicitly so it never leaks from the Ansible process environment.
    """
    pass_through = [
        "HOME",
        "PATH",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "BWS_PROFILE",
        "BWS_CONFIG_FILE",
    ]
    env = {}
    for key in pass_through:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    # Ensure PATH has a sensible fallback so bws can find system libs.
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["BWS_ACCESS_TOKEN"] = token
    return env


def _run_bws(bws_bin: str, args: list, token: str) -> str:
    """Run a bws command and return stdout.

    Args:
      bws_bin: Resolved path to the bws binary.
      args:    CLI arguments to pass after the binary name.
      token:   BWS access token (passed via environment, not logged).

    Returns:
      Decoded stdout string.

    Raises:
      AnsibleError on non-zero exit code.
    """
    cmd = [bws_bin] + args
    # Log the command at vvv but never the token or output (which may contain secrets).
    display.vvv(f"bws lookup: running: {' '.join(cmd)}")

    try:
        result = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            env=_build_env(token),
            check=False,
        )
    except FileNotFoundError as exc:
        raise AnsibleError(
            f"Failed to execute bws binary at '{bws_bin}': {exc}"
        ) from exc

    if result.returncode != 0:
        # Stderr from bws may contain the secret id but should not contain values;
        # it is safe to surface for diagnostics.
        detail = result.stderr.strip() or result.stdout.strip() or "(no output)"
        raise AnsibleError(
            f"bws command failed (exit {result.returncode}): {detail}"
        )

    return result.stdout


def _resolve_by_uuid(bws_bin: str, secret_uuid: str, token: str) -> str:
    """Fetch a secret by its UUID."""
    display.vvv(f"bws lookup: resolving by UUID: {secret_uuid}")
    raw = _run_bws(bws_bin, ["secret", "get", secret_uuid], token)
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AnsibleError(
            f"bws returned non-JSON output for UUID '{secret_uuid}': {exc}"
        ) from exc

    value = payload.get("value")
    if value is None:
        raise AnsibleError(
            f"Secret UUID '{secret_uuid}' was found but contains no 'value' field."
        )
    return value


def _resolve_by_key(bws_bin: str, secret_key: str, token: str) -> str:
    """Fetch a secret by its exact key name."""
    display.vvv(f"bws lookup: resolving by key name: {secret_key}")
    raw = _run_bws(bws_bin, ["secret", "list"], token)
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AnsibleError(
            f"bws returned non-JSON output for secret list: {exc}"
        ) from exc

    if not isinstance(payload, list):
        raise AnsibleError(
            "bws secret list returned unexpected JSON structure (expected a list)."
        )

    matches = [entry for entry in payload if entry.get("key") == secret_key]

    if not matches:
        raise AnsibleError(
            f"No Bitwarden Secrets Manager secret found with key '{secret_key}'. "
            "Check the key name or use a UUID ref instead."
        )

    if len(matches) > 1:
        uuids = ", ".join(entry.get("id", "<unknown>") for entry in matches)
        raise AnsibleError(
            f"Multiple secrets matched key '{secret_key}': {uuids}. "
            "Key names must be unique; use a secret UUID ref to disambiguate."
        )

    value = matches[0].get("value")
    if value is None:
        raise AnsibleError(
            f"Secret key '{secret_key}' was found but contains no 'value' field."
        )
    return value


def _resolve_term(bws_bin: str, term: str, token: str) -> str:
    """Dispatch a single lookup term to the appropriate resolver."""
    # Bare UUID
    if _UUID_RE.match(term):
        return _resolve_by_uuid(bws_bin, term, token)

    # secret/<uuid>
    if term.startswith("secret/"):
        uuid_part = term[len("secret/"):]
        if not _UUID_RE.match(uuid_part):
            raise AnsibleError(
                f"Invalid secret ref '{term}': the 'secret/' prefix requires a valid UUID "
                f"(got '{uuid_part}')."
            )
        return _resolve_by_uuid(bws_bin, uuid_part, token)

    # key/<name>
    if term.startswith("key/"):
        key_name = term[len("key/"):]
        if not key_name:
            raise AnsibleError(
                "Invalid secret ref 'key/': a non-empty key name is required after 'key/'."
            )
        return _resolve_by_key(bws_bin, key_name, token)

    raise AnsibleError(
        f"Invalid secret ref '{term}'. "
        "Expected one of: <uuid>, secret/<uuid>, key/<exact-name>."
    )


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        """Resolve one or more Bitwarden Secrets Manager secret refs.

        Args:
          terms: List of secret identifier strings.

        Returns:
          List of resolved secret value strings (one per term).
        """
        bws_bin = _resolve_bws_binary()
        token = _load_access_token()

        results = []
        for term in terms:
            display.vvv(f"bws lookup: processing term: {term}")
            value = _resolve_term(bws_bin, term, token)
            # Never log the resolved value — only note success at vvv.
            display.vvv(f"bws lookup: resolved term '{term}' successfully")
            results.append(value)

        return results
