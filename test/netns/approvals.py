#!/usr/bin/env python3
"""The rows of the approval signature (`mode: managed`): what is refused without the right one,
judged by the answer, the rules in force and what the zones reach. The signer is openssl, over a
message that approval.py builds on its own. Run by run.sh after managed.py. Standard library only.

  approvals.py OUT_DIR GW_LOG
"""

import json
import signal
import time

from harness import *

NARROW, WIDE = "allow_domains: [allowed.example]", "allow_domains: [allowed.example, later.example]"
OTHER = Signer(os.urandom(32))


def held(c, what, z="a"):
    """The rules in force are the narrow ones."""
    c(what + ": rules in force", (state(z), dns(z, "allowed.example"), dns(z, "later.example")), (before[z], YES, NX))


def applied(z):
    return tenants()[z]["applied"]


def state(z):
    """With the token: a refusal does not change it."""
    t = tenants()[z]
    return t["applied"], t["token"]


def narrow(z):
    r = apply(z, NARROW)
    before[z] = state(z)
    return r


def reloads():
    """How many the service has ended, as it says in its log."""
    return sum(l.startswith(("reloaded ", "reload refused")) for l in open(LOG, errors="replace"))


def hup():
    n = reloads()
    gw.send_signal(signal.SIGHUP)
    for _ in range(1000):
        if reloads() > n:
            return api("GET", "/v1/status")[1]
        time.sleep(0.01)
    raise SystemExit("the service said nothing of a reload within 10 s of the signal")


before = {}
config("managed")
gw = start()

# --- the right signature, and what is none
c = Checks("api.approval.signature")
create("a")
r = apply("a", "{}", approval_id="sha256:0a/b@1")
row = applied("a")
c("applied", (r[0], r[1].get("approval_id"), r[1].get("key"), row["approval_id"], row["key"]),
  (200, "sha256:0a/b@1", KEY.public, "sha256:0a/b@1", KEY.public))
c("narrow", narrow("a")[0], 200)
h = Hold("a", "allowed.example")
good = signed("a", rules(WIDE, **now("a")))
sig = base64.b64decode(good["signature_base64"])
CASES = [
    ("no signature", {k: v for k, v in good.items() if k != "signature_base64"}, 400),
    ("null", {**good, "signature_base64": None}, 400),
    ("no approval id", {k: v for k, v in good.items() if k != "approval_id"}, 400),
    ("neither, as before", rules(WIDE, **now("a")), 400),
    ("approval id with a line end", signed("a", {**good, "approval_id": "a\nb"}), 400),
    ("not base64", {**good, "signature_base64": "%%"}, 400),
    ("empty", {**good, "signature_base64": ""}, 403),
    ("truncated", {**good, "signature_base64": b64(sig[:63])}, 403),
    ("one byte more", {**good, "signature_base64": b64(sig + b"\0")}, 403),
    ("zeros", {**good, "signature_base64": b64(bytes(64))}, 403),
    ("one bit off", {**good, "signature_base64": b64(bytes([sig[0] ^ 1]) + sig[1:])}, 403),
    ("another key", signed("a", good, key=OTHER), 403),
    ("not signed, and not YAML", {**good, "config_base64": b64("a: [")}, 403),  # not read before the signature is checked
    ("the documents only", {**good, "signature_base64": b64(KEY.sign(WIDE.encode() + SETTINGS.encode()))}, 403),
]
got = []
for what, body, want in CASES:
    code, b = put("a", body)
    got.append("%s %d" % (what, code))
    c(what, (code, "error" in b), (want, True))
    held(c, what)
c("connection", h.end(), ECHO)
c("control: the good one", (put("a", good)[0], dns("a", "later.example")), (200, YES))
c.done(", ".join(got) + "; after each the rules in force and an open connection stay; the untouched request 200")

# --- signed for something else, or changed after signing
c = Checks("api.approval.bound")
narrow("a")
OWN = "projects: {shop: {trusted: {add: [later.example]}}}"
base = rules(NARROW + "\n", settings=OWN, caller_keys=["ports"], **now("a"))
good = signed("a", base)
w = wire("a")
CHANGED = [
    ("copy, one byte", {"config_base64": b64(NARROW + "#")}), ("copy, one byte more", {"config_base64": b64(NARROW + "\n\n")}),
    ("wider copy", {"config_base64": b64(WIDE)}),
    ("settings, one byte", {"settings_base64": b64(OWN + " ")}), ("no settings", {"settings_base64": b64("{}")}),
    ("a byte moved from copy to settings", {"config_base64": b64(NARROW), "settings_base64": b64("\n" + OWN)}),
    ("trusted", {"trusted": True}), ("project", {"project": "shop2"}), ("caller's keys", {"caller_keys": ["ports", "allow_ips"]}),
    ("no caller's keys", {"caller_keys": []}), ("approval id", {"approval_id": "4f4e67d"}),
]
got = []
for what, change in CHANGED:
    code = put("a", {**good, **change})[0]
    got.append("%s %d" % (what, code))
    c(what, code, 403)
    held(c, what)
ELSEWHERE = [
    ("tenant b", {"name": "b"}), ("b's wire", {"wired": wire("b")}), ("another MAC", {"wired": {**w, "mac": "02:00:5e:10:01:03"}}),
    ("another address", {"wired": {**w, "address": "10.100.1.3/24"}}), ("another prefix", {"wired": {**w, "address": "10.100.1.1/25"}}),
    ("another peer MAC", {"wired": {**w, "peer": {**w["peer"], "mac": "02:00:5e:10:01:03"}}}),
    ("another peer address", {"wired": {**w, "peer": {**w["peer"], "address": "10.100.1.3"}}}),
    ("another instance", {"instance": "0" * 32}), ("another token", {"token": "0" * 32}), ("a count for a token", {"token": "1"}),
]
for what, meant in ELSEWHERE:
    code = put("a", signed("a", rules(WIDE, **now("a")), **meant))[0]
    got.append("for %s %d" % (what, code))
    c("for " + what, code, 403)
    held(c, "for " + what)
# signed for the instance it names and the token that is there: only the comparison of the instance refuses it
code = put("a", signed("a", rules(WIDE, **{**now("a"), "instance": "0" * 32})))[0]
c("names another instance", code, 409)
held(c, "names another instance")
c("control: unchanged", put("a", good)[0], 200)
# a prefix length that is not everybody's
delete("a")
SMALL = wire("a", address="10.100.1.1/28")
c("a /28", create("a", address="10.100.1.1/28")[0], 201)
c("signed for a /24", (put("a", signed("a", rules(WIDE, **now("a"))))[0], dns("a", "later.example")), (403, NX))
c("signed for the /28", (put("a", signed("a", rules(WIDE, **now("a")), wired=SMALL))[0], dns("a", "later.example")), (200, YES))
delete("a")
create("a")
c.done(", ".join(got) + "; the rules in force stay; the unchanged request 200; a tenant with a /28 takes what was signed for that and not for a /24")

# --- whoever can create tenants, but not sign
c = Checks("api.approval.swapped-wires")
create("b")
delete("a")
delete("b")
# a's wire under the name b, for which the host signs wide rules, meaning b's wire
swapped = {**wire("a"), "label": "shop.trusted"}
r = api("PUT", "/v1/tenants/b", swapped)
c("created", r[0], 201)
c("b's rules for it", put("b", signed("b", rules(WIDE, **now("b")), wired=wire("b")))[0], 403)
c("zone a", (dns("a", "allowed.example"), dns("a", "later.example")), (NX, NX))
c("control: meant for that wire", (put("b", signed("b", rules(WIDE, **now("b")), wired=wire("a")))[0], dns("a", "later.example")), (200, YES))
delete("b")
c.done("tenant b made on zone a's wire: the rules the host signed for b on its own wire are refused (403), zone a stays closed; control: signed for that wire they apply")

# --- replay
c = Checks("api.approval.replay")
create("a")
old = signed("a", rules(WIDE, **now("a")))
c("wide, the first time", (put("a", old)[0], dns("a", "later.example")), (200, YES))
c("narrow", narrow("a")[0], 200)
got = []


def replay(what, z="a", closed=False):
    """The old request as it was, and with what the gateway asks for now put in."""
    at = now(z)
    for how, body in ((", as it was", old), (", brought up to date", {**old, **at}), (", its instance only", {**old, "instance": at["instance"]}), (", its token only", {**old, "token": at["token"]})):
        code = put(z, body)[0]
        got.append("%s%s %d" % (what, how, code))
        # what does not name what is there is late (409); what does was not signed (403)
        c(what + how, code, 403 if (body["instance"], body["token"]) == (at["instance"], at["token"]) else 409)
        if closed:
            c(what + how + ": closed", (applied(z), dns(z, "allowed.example")), (None, NX))
        else:
            held(c, what + how, z)


replay("after a narrower one")
stop("a")
create("a")
replay("after stop and start", closed=True)
delete("a")
create("a")
replay("after delete and create", closed=True)
c("narrow again", narrow("a")[0], 200)
gw.kill()
gw.wait()
gw = start()
create("a")
c("restarted", api("GET", "/v1/status")[1]["approval_keys"], [KEY.public])
replay("after a restart", closed=True)
c("the owner signs the same rules again", (apply("a", NARROW)[0], dns("a", "allowed.example")), (200, YES))
before["a"] = state("a")
replay("and after that")
c.done(", ".join(got) + "; signed again for the new instance the same approval applies")

# --- somebody between the gateway and the signer, who shows it something else and keeps requests back
c = Checks("api.approval.withheld")
narrow("a")
count, there = applied("a")["revision"], now("a")
FORETOLD = [str(count + 1), str(count + 2), "0" * 32, there["token"][::-1], there["instance"]]
early = [signed("a", rules(WIDE, **{**there, "token": t})) for t in FORETOLD]
kept = signed("a", rules(WIDE, **there))
got = []


def try_all(when):
    for body in early:
        for how, b in (("", body), (", corrected", {**body, "token": now("a")["token"]})):
            code = put("a", b)[0]
            got.append(code)
            c("%s: signed for %s%s" % (when, body["token"], how), code, 403 if how else 409)
            held(c, "%s: signed for %s%s" % (when, body["token"], how))


try_all("before")
c("no refusal changed the token", now("a"), there)
seen = [there["token"]]
for i in range(2):
    c("narrow", narrow("a")[0], 200)
    seen.append(now("a")["token"])
    try_all("%d applies later" % (i + 1))
    c("a true one kept back", put("a", kept)[0], 409)
    held(c, "a true one kept back")
r = apply("a", NARROW)
seen.append(r[1]["token"])
c("the answer has the next one", r[1]["token"], now("a")["token"])
stop("a")
c("none while stopped", tenants()["a"]["token"], None)
seen.append(create("a")[1]["token"])
c("tokens", (len(set(seen)), {len(t) for t in seen}), (5, {32}))
c.done("wide rules signed for a token the gateway did not have (the next counts, an invented one) are refused then and after 1 and 2 more applies, %d times; a true one kept back is refused after the next apply; each apply and start has a new token, a refusal leaves it" % len(got))

# --- the key: only the file has it
c = Checks("api.approval.keys")
paths = [api(m, p, {"keys": [OTHER.public], "approval": {"keys": [OTHER.public]}})[0]
         for m in ("PUT", "POST") for p in ("/v1/approval", "/v1/keys", "/v1/status", "/v1/config")]
c("no way through the API", set(paths), lambda s: s <= {404, 405})
c("nor in a create", api("PUT", "/v1/tenants/b", {**wire("b"), "approval": {"keys": [OTHER.public]}})[0], 400)
c("nor in the rules", put("a", {**signed("a", rules(WIDE, **now("a")), key=OTHER), "key": OTHER.public})[0], 400)
code = "open('%s','a').write('x')" % CONF
p = subprocess.run(["setpriv", "--reuid", "65534", "--regid", "65534", "--groups", str(GID), "python3", "-c", code], capture_output=True, text=True)
c("who may use the API may not write the file", "PermissionError" in p.stderr, True)
c("keys", api("GET", "/v1/status")[1]["approval_keys"], [KEY.public])
# change of keys: both, then the new one only
config("managed", keys=[KEY.public, OTHER.public])
c("both", (hup()["approval_keys"], put("a", signed("a", rules(NARROW, **now("a")), key=OTHER))[0], narrow("a")[0]), ([KEY.public, OTHER.public], 200, 200))
h = Hold("a", "allowed.example")
config("managed", keys=[OTHER.public])
c("the new one only", hup()["approval_keys"], [OTHER.public])
held(c, "after the change")
c("the old key", apply("a", WIDE)[0], 403)
held(c, "the old key")
c("connection", h.end(), ECHO)
c("the new key", (put("a", signed("a", rules(NARROW, **now("a")), key=OTHER))[0], applied("a")["key"]), (200, OTHER.public))
# a file that does not read changes nothing
for what, keys in (("not a key", ["ed25519:AAAA"]), ("zeros", ["ed25519:" + b64(bytes(32))])):
    config("managed", keys=keys)
    st = hup()
    c(what, (st["last_reload"]["ok"], st["approval_keys"], st["state"]), (False, [OTHER.public], "degraded"))
    p = subprocess.run(["/usr/bin/sekimore-gw", "config", "check"], capture_output=True, text=True)
    c(what + ": config check", (p.returncode, "approval.keys" in p.stderr), (1, True))
c("still the old key", apply("a", WIDE)[0], 403)
# a key taken out of a file that has a mistake elsewhere: it stays, and the status says so
config("managed", keys=[KEY.public, OTHER.public])
c("both again", hup()["state"], "running")
config("managed", "dnss: {}\n", keys=[OTHER.public])
st = hup()
said = subprocess.run(["/usr/bin/sekimore-gw", "status"], capture_output=True, text=True).stdout
c("a mistake elsewhere", (st["state"], st["approval_keys"]), ("degraded", [KEY.public, OTHER.public]))
c("the CLI says it", said, lambda s: s.startswith("degraded ") and "last reload failed (" in s and "dnss" in s and s.count("\n") == 1)
config("managed", keys=[OTHER.public])
c("mended", (hup()["state"], api("GET", "/v1/status")[1]["approval_keys"]), ("running", [OTHER.public]))
# taken out while an apply it signed is being read
late = []
SLOW = WIDE + "\nports:\n" + "".join(" %s%d.5\n" % ("? " * 50, i) for i in range(390))  # some 0.02 s to read
for i in range(16):
    config("managed", keys=[KEY.public, OTHER.public])
    hup()
    c("narrow, the new key", put("a", signed("a", rules(NARROW, **now("a")), key=OTHER))[0], 200)
    before["a"] = state("a")
    body = signed("a", rules(SLOW, caller_keys=["ports"], **now("a")))
    was = now("a")["token"]
    answer = []
    t = threading.Thread(target=lambda: answer.append(put("a", body)[0]))
    config("managed", keys=[OTHER.public])
    t.start()
    time.sleep(0.001 * i)
    gw.send_signal(signal.SIGHUP)
    while KEY.public in api("GET", "/v1/status")[1]["approval_keys"]:
        time.sleep(0.001)
    # what is in force once the key is gone tells which answer is right, however late it comes
    in_time = now("a")["token"] != was
    t.join()
    code = answer[0]
    if in_time:
        c("in force before the key was gone", code, 200)
    else:
        late.append(code)
        c("answered after the key was gone", code, 403)
        held(c, "answered after the key was gone")
c("some were (%d)" % len(late), len(late), lambda n: n >= 3)
# the last one can have been in time
c("narrow again", put("a", signed("a", rules(NARROW, **now("a")), key=OTHER))[0], 200)
# a key that is nobody's cannot be told from one of which the owner is not here: the refusal says where to look
config("managed", keys=["ed25519:" + b64(bytes([2]) + bytes(31))])
c("a point that is none", hup()["state"], "running")
r = apply("a", WIDE)
c("refused with a hint", (r[0], "compare approval.keys" in r[1].get("error", "")), (403, True))
c.done("no request changes the keys (%s), a user of the socket cannot write the file; with a second key in the file both sign, with the first taken out it is refused and the rules in force stay; a key that is not one, or a mistake elsewhere, refuses the file, the keys stay and the status is degraded; %d applies answered after their key was taken out: 403" % (sorted(set(paths)), len(late)))

# --- no key
c = Checks("api.approval.no-key")
config("managed", keys=[])
st = hup()
c("reload", (st["last_reload"]["ok"], st["approval_keys"], st["state"]), (True, [], "degraded"))
before["a"] = state("a")
r = apply("a", WIDE)
c("refused", (r[0], "approval.keys" in r[1].get("error", "")), (403, True))
c("unsigned", put("a", {**rules(WIDE, **now("a")), "approval_id": "x", "signature_base64": ""})[0], 403)
held(c, "no key")
gw.kill()
gw.wait()
gw = start()
create("a")
said = subprocess.run("/usr/bin/sekimore-gw status; /usr/bin/sekimore-gw config check", shell=True, capture_output=True, text=True).stdout
c("the CLI", said, lambda s: "no approval key: rules are refused\n" in s and "ok approval_keys=0" in s)
c("the log", sum("no approval.keys" in l for l in open(LOG)), 2)
c("from the start", (apply("a", NARROW)[0], dns("a", "allowed.example"), applied("a")), (403, NX, None))
gw.kill()
gw.wait()
config("managed", keys=["ed25519:AAAA"])
p = subprocess.run(["/usr/bin/sekimore-gw", "serve"], capture_output=True, text=True, timeout=10)
c("a key that is none, from the start", (p.returncode, "approval.keys" in p.stdout + p.stderr), (2, True))
config("managed")
gw = start()
create("a")
c("control: with the key", (apply("a", NARROW)[0], dns("a", "allowed.example")), (200, YES))
c.done("without a key in the file every apply is 403, signed or not, status and CLI say so (%s); the rules in force stay over a reload; from the start nothing passes; a malformed key: the service does not start" % said.splitlines()[0])

# --- what is recorded
c = Checks("api.approval.recorded")
PATH = "/v1/records/gateway/manage?limit=1000&after=%d"
for _ in range(40):  # they are written a moment later
    last = api("GET", PATH % max(0, api("GET", PATH % 0)[1]["newest"] - 200))[1]["records"]
    if last[-1]["event"] == "rules":
        break
    time.sleep(0.1)
c("the last apply", {k: last[-1].get(k) for k in ("event", "ok", "approval_id", "key")}, {"event": "rules", "ok": True, "approval_id": "4f4e67c", "key": KEY.public})
c("refusals", sum(x["event"] == "rules" and x.get("code") == 403 for x in last), lambda n: n > 20)
c.done("gateway/manage has the approval id and the key of an apply, and the refused ones with 403")
delete("a")
gw.terminate()
gw.wait()

# --- standalone has no signatures
c = Checks("api.approval.standalone")
A = """tenants:
  - name: a
    mac: "02:00:5e:10:01:01"
    address: 10.100.1.1/24
    peer: { mac: "02:00:5e:10:01:02", address: 10.100.1.2 }
    allow_domains: [allowed.example%s]
"""
config("standalone", A % "")
gw = start()
for _ in range(50):
    if "a" in tenants():
        break
    time.sleep(0.1)
st = api("GET", "/v1/status")[1]
c("runs without a key", (st["state"], st["approval_keys"], dns("a", "allowed.example")), ("running", None, YES))
c("signed rules", put("a", signed("a", rules(WIDE, instance="0" * 32, token="0" * 32)))[0], 409)
config("standalone", A % ", later.example")
c("the file widens it", (hup()["last_reload"]["ok"], dns("a", "later.example")), (True, YES))
config("standalone", A % "" + "approval: {keys: [%s]}\n" % json.dumps(KEY.public))
st = hup()
c("a key there is refused, as it would do nothing", (st["last_reload"]["ok"], dns("a", "later.example")), (False, YES))
c.done("mode standalone: no key needed, the file decides, rules through the API stay 409 also when signed")
gw.terminate()
gw.wait()
done()
