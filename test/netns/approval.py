#!/usr/bin/env python3
"""Signs rules requests the way the owner of the approval key has to: what is signed, written a
second time from the README, with openssl as the signer. Standard library only.

  approval.py            write approval-vectors.json next to this file
"""

import base64
import json
import os
import subprocess
import tempfile

DOMAIN = b"sekimore-gw approved rules v1"


def b64(b):
    return base64.b64encode(b).decode()


def message(name, wire, r):
    """`wire` is the body the tenant was created with, `r` the body of the rules request."""
    keys = r.get("caller_keys", [])
    text = [name, wire["mac"], wire["address"], wire["peer"]["mac"], wire["peer"]["address"], r["instance"],
            r["token"], r["approval_id"], r["project"], "true" if r["trusted"] else "false", str(len(keys)), *keys]
    fields = [DOMAIN, *(t.encode() for t in text), base64.b64decode(r["config_base64"]), base64.b64decode(r["settings_base64"])]
    return b"".join(len(f).to_bytes(8, "big") + f for f in fields)


class Signer:
    """An approval key, from its 32 secret bytes."""

    def __init__(self, seed):
        self.der = bytes.fromhex("302e020100300506032b657004220420") + seed
        pub = self.run(["pkey", "-inform", "DER", "-in", "/dev/stdin", "-pubout", "-outform", "DER"], self.der)
        self.public = "ed25519:" + b64(pub[-32:])

    @staticmethod
    def run(args, given=b""):
        return subprocess.run(["openssl", *args], input=given, capture_output=True, check=True).stdout

    def sign(self, m):
        # openssl wants the size of the message before it signs: a file, not a pipe
        with tempfile.NamedTemporaryFile() as f:
            f.write(m)
            f.flush()
            return self.run(["pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", "/dev/stdin", "-in", f.name], self.der)

    def signed(self, name, wire, r):
        return {**r, "signature_base64": b64(self.sign(message(name, wire, r)))}


def main():
    # the first key of RFC 8032, 7.1: everybody has it
    key = Signer(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    wires = [{"mac": "02:00:5e:10:0%d:01" % n, "address": "10.100.%d.1/24" % n,
              "peer": {"mac": "02:00:5e:10:0%d:02" % n, "address": "10.100.%d.2" % n}} for n in (1, 2)]
    config = b"schema: 1\nallow_domains: [pypi.org]\ntrusted: {add: [deploy.example]}\nports: {web: 8080}\n"
    settings = b"schema: 1\nceiling: {deny_domains: [gist.example]}\n"
    cases = [
        ("first rules of a sandbox", "sandbox", wires[0], "00112233445566778899aabbccddeeff", "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "4f4e67c", False, ["ports"], config, settings),
        ("the trusted zone, a /28, two caller's keys", "trusted", wires[1], "ffeeddccbbaa99887766554433221100", "5a5a0000111122223333444455556666", "4f4e67c", True, ["ports", "x-note"], config, settings),
        ("empty documents, no caller's keys, bytes that are not ASCII", "sandbox", wires[0], "00112233445566778899aabbccddeeff", "deadbeef0000000000000000cafef00d", "sha256:0a1b", False, [], "{} # café\r\n".encode(), b"{}"),
    ]
    wires[1]["address"] = "10.100.2.1/28"
    out = []
    for what, name, wire, instance, token, approval, trusted, keys, c, s in cases:
        r = {"instance": instance, "token": token, "config_base64": b64(c), "settings_base64": b64(s), "project": "shop",
             "trusted": trusted, "caller_keys": keys, "approval_id": approval}
        out.append({"what": what, "name": name, "tenant": wire, "request": key.signed(name, wire, r),
                    "public_key": key.public, "message_hex": message(name, wire, r).hex()})
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "approval-vectors.json"), "w") as f:
        json.dump({"about": "PUT /v1/tenants/{name}/rules with its signature. The secret key is the one of RFC 8032, 7.1, test 1: never configure it.",
                   "secret_key_hex": key.der[-32:].hex(), "vectors": out}, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
