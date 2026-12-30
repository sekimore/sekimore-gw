# sekimore-gw

A gateway for sandboxed workloads, run as a plain systemd service on Debian (no Docker).
Each wire interface is one tenant: it is found by its MAC, moved into its own network
namespace and put behind a built-in wire guard. The tenant's peer gets DNS answers only for
the names it is allowed, and its outbound TCP is judged by name and connected by the gateway.

**Status: 0.5 in development.** This repository holds the 0.5 line, written from scratch.
The 0.2 / 0.3 gateway (a container image) is a separate project with its own history.

## What works so far

- One configuration file, `/etc/sekimore-gw/gateway.yml`, read strictly: an unknown key, a
  wrong type or a duplicate refuses the whole file. `systemctl reload` re-reads it; a file that
  does not read leaves the running configuration as it is. `mode: standalone` has the tenants
  in the file; with `mode: managed` they come through the API (below).
- Wire guard (nftables and sysctls, in the tenant's namespace, before the interface goes up):
  one peer MAC and one peer IPv4 source, ARP only for that pair, IPv6 off, DHCP dropped, and
  nothing addressed to the gateway but DNS and ping. It cannot be turned off.
- DNS from the tenant's `allow_domains` and `allow_tcp` hosts; answers pointing at private,
  loopback, link-local or other special addresses, the host's own addresses (read at start,
  on reload and when a tenant is created: list one that comes later in `deny`) or the `deny` ranges are dropped. IPv4 only.
- Egress: TCP is redirected to the gateway, judged by the TLS SNI (443) or the HTTP `Host` (80)
  without terminating TLS, and connected to the name as the gateway resolves it, never to the
  address the peer chose. Plain HTTP passes one request per connection (`Connection: close`).
  TCP 22 only to hosts in `allow_tcp` (`["git.example:22"]`), at addresses the gateway's DNS
  gave that tenant for that name. Open connections are closed when new rules no longer allow
  them, when their tenant is removed, and after 10 minutes without traffic.
- API on a unix socket (`/run/sekimore-gw/api.sock`, for root and the group
  `sekimore-gw-admin`; with `mode: managed` that group decides what the tenants may reach).
  The CLI reads from it:

  ```
  sekimore-gw status
  sekimore-gw tenants
  sekimore-gw config check /etc/sekimore-gw/gateway.yml
  sekimore-gw records
  sekimore-gw records tenant/sandbox/conn --last 20
  ```
- Records of what each tenant did, kept on disk (below).

## Managed mode

A program on the host owns the tenants and the approved rules and gives them to the gateway. They
are in memory only: after a restart there are no tenants and nothing passes until they are given
again.

Access to the API's socket (its owner and the group `sekimore-gw-admin`) is the only
authentication for now: whoever can write to it decides what the tenants may reach.

| Request | |
|---|---|
| `GET /v1/version`, `/v1/status`, `/v1/tenants` | also with `mode: standalone` |
| `PUT /v1/tenants/{name}` | create a tenant, or start a stopped one. Closed until it has rules |
| `PUT /v1/tenants/{name}/rules` | put approved rules in force, as a whole |
| `POST /v1/requests:check` | what a requested `config.yml` would change (also with `mode: standalone`) |
| `POST /v1/tenants/{name}/stop` | drop its rules, close its connections, take its interface down |
| `DELETE /v1/tenants/{name}` | the same, and delete its namespace; the interface is parked |

```
PUT /v1/tenants/sandbox
{"mac": "02:00:5e:10:01:01", "address": "10.100.1.1/24",
 "peer": {"mac": "02:00:5e:10:01:02", "address": "10.100.1.2"}, "label": "shop.sandbox"}

201 (200 if it was there already)
{"name": "sandbox", "instance": "5f0c...", "state": "up", "rules": false, "applied": null, ...}

PUT /v1/tenants/sandbox/rules
{"instance": "5f0c...", "if_revision": 0,
 "config_base64": "...", "settings_base64": "...", "project": "shop", "trusted": false,
 "caller_keys": ["ports"]}

200
{"name": "sandbox", "instance": "5f0c...", "revision": 1, "project": "shop", "trusted": false,
 "own_section": true}

POST /v1/tenants/sandbox/stop      {"instance": "5f0c..."}     200, the tenant's row
DELETE /v1/tenants/sandbox         {"instance": "5f0c..."}     200, {"name": "sandbox", "deleted": true}

GET /v1/tenants
{"tenants": [{"name": "sandbox", "instance": "5f0c...", "state": "up", "rules": true,
              "applied": {"revision": 1, "at_unix": 1700000000, "project": "shop", "trusted": false}, ...}],
 "leftovers": [{"name": "old", "netns": "gwt-old"}]}
```

- `instance` is a new value each time a tenant is created or started again, also after a restart
  of the gateway. `if_revision` is the `revision` the caller knows to be in force, 0 if none was
  applied yet. If either is not what is there, the answer is 409 and nothing changes: a request
  that arrives late does not undo a newer one. Read the tenant again and decide again.
- `leftovers` are namespaces an earlier run left. Create the tenant again, or delete it with
  `{"instance": null}`.
- A refusal is `{"error": "<one line, plain ASCII>"}`: 400 for a request that is not well
  formed, 404 for no such tenant, 409 as above, 422 for a document that is refused, 503 for a
  check when eight are under way (send it again later; the other requests do not wait for checks).

`config_base64` is the approved copy of the project's `config.yml`:

```yaml
schema: 1
allow_domains: [pypi.org, .pythonhosted.org]
allow_tcp: ["git.example:22"]
trusted:                          # what differs for the trusted zone
  add: ["*.cloud.example", "deploy.example:22"]
  remove: [pypi.org]
```

`settings_base64` is the person's own document (`{}` for none; leaving it out is an error):

```yaml
schema: 1
ceiling:
  deny_domains: [gist.example]    # nothing opens these, on any port
projects:
  shop:
    trusted: { add: [status.example] }
```

- A tenant with `trusted: true` gets the project's `trusted` difference and then the person's.
  Each first removes, then adds. The ceiling is judged last.
- A document that does not read, or has a key the gateway cannot enforce, changes nothing.
  `caller_keys` names the top-level keys the caller reads itself.
- A document has at most 256 KiB, 2000 entries and 250 of `[` and `{`, also counted in comments
  and quotes; YAML anchors, aliases and directives are refused. The costliest document found within
  that takes about 0.2 s and 100 MB to read. `gateway.yml` has the same limits, with 1 MiB and
  1000 brackets.
- Rules replace the ones before them at once. Open connections the new rules still allow stay;
  the others are closed.
- A stopped tenant takes no rules until it is created again. A tenant whose interface was
  replaced must be stopped or deleted first.

Before a person approves a changed `config.yml`:

```
POST /v1/requests:check
{"config_base64": "...", "approved_base64": "...", "settings_base64": "...",
 "project": "shop", "caller_keys": ["ports"]}

{"ok": true, "errors": [],
 "others_keys": [{"key": "ports", "shown": "ports", "callers": true}],
 "changes": {"opens": true,
             "added": [{"key": "allow_domains", "entry": ".example.com", "effect": "opens"}],
             "removed": []},
 "over_ceiling": [{"key": "allow_domains", "entry": ".example.com", "whole": false,
                   "by": ["gist.example.com"], "by_count": 1}],
 "held_back": [{"key": "trusted.add", "entry": "status.example", "whole": true,
                "by": ["status.example"], "by_count": 1}],
 "approved_error": null}
```

- It reads with the reader that applies: `ok` is whether the document would be applied, `errors`
  why not. `changes`, `over_ceiling` and `held_back` are `null` when there is nothing to compare.
- `effect` is what a changed line does to what is enforced, with the ceiling and the person's
  settings for `project`: `opens`, `closes` or `none`. Removing a line can open (one of
  `trusted.remove`), and can do nothing (a wildcard covers it). `changes.opens` is whether
  anything at all would pass that is refused now, in either zone. `ok` does not say so.
- `over_ceiling` and `held_back` are about every entry of the document, changed or not. `whole`:
  nothing of the entry is left; otherwise a part of its wildcard is cut.
- `held_back` are the entries that do nothing, or less than they say, in the trusted zone because
  the person's own settings remove them there (`by`). They start to work when the person drops
  that removal, without another approval: show them to who approves.
- `others_keys` are the top-level keys that are not the gateway's. Show `shown`, compare `key`:
  that one is as written and can hold anything. `callers` is whether `caller_keys` has it.
  Everything else in the answer is plain ASCII and safe to show.
- `approved_base64` is left out before the first approval. An approved copy that does not read
  any more is reported in `approved_error`, and every entry then counts as new.

## Records

What each tenant did, and what was done to the tenants, as numbered JSON lines under
`/var/lib/sekimore-gw/records`. Also with `mode: standalone`.

| Stream | |
|---|---|
| `tenant/<name>/dns` | names asked for, the answer and why |
| `tenant/<name>/conn` | connections: `deny`, or `allow` (written before the first byte goes on) and `end` with the bytes |
| `tenant/<name>/guard` | what the wire guard dropped, counted every 10 seconds |
| `gateway/manage` | tenants created, stopped, deleted; rules applied or refused; starts and reloads of the service |

```
GET /v1/records
{"streams": [{"source": "tenant/sandbox", "stream": "conn", "live": true, "oldest": 1, "newest": 7,
              "bytes": 1204, "limit": 8388608, "lost": 0, "error": null}, ...]}

GET /v1/records/tenant/sandbox/conn?after=5&limit=100
{"source": "tenant/sandbox", "stream": "conn", ...,
 "records": [{"seq": 6, "at_unix_ms": 1798675322005, "event": "deny", "conn": 3, "kind": "tls",
              "orig": "198.51.100.10:443", "name": "denied.example",
              "reason": "denied.example is not in allow_domains"}, ...],
 "next": null, "damaged": 0}
```

- `next` is what to send as `after` for the page that follows, `null` on the last one. A page has
  at most 1000 records (100 without `limit`) and 1 MiB. Four are read at a time; more get 503.
- `seq` goes on across restarts and when a deleted tenant's name is used again; order by it, not
  by the time. `start` marks a new making of the tenant, with its `instance`.
- Not recorded: HTTP paths, queries, headers and bodies, and the text of rule documents. A `Host`
  with more in it than a name is recorded as `null`. All text is printable ASCII, the rest escaped.
- Each stream has at most 8 MiB, all together 512 MiB (`records:` in `gateway.yml`); the oldest
  segment goes first. A tenant fills only its own streams. The records of a deleted tenant stay
  until there are more than 192 of them or a new tenant needs the room.
- Recording never holds up traffic or decides about it. Above 1000 refusals (then 20 a second) or
  2000 other records (then 100 a second) in a stream, or when the disk is full or does not answer,
  records are left out. They are counted: in `lost`, in the status, and by a record `lost` in the
  stream once it can be written. While records cannot be written the status is `degraded`.
- `gateway/manage` is synced to the disk at each record; of the others a power failure can take
  the last half minute.

## Limits

- Without terminating TLS the gateway sees only the SNI. A client can send an allowed SNI and a
  different `Host` inside TLS (domain fronting) to a service that routes on it; with ECH the
  SNI seen is the outer one. Allow only names whose service you trust not to front for others.
- A wire interface is unguarded until the gateway moves it. Keep the host's network manager
  off it, for example with the files in `/usr/share/doc/sekimore-gw/examples` (networkd,
  NetworkManager, udev). A removed tenant's interface is parked down in the namespace
  `gw-parked`, not returned to the host.

## Relation to sekimore-vm

[sekimore-vm](https://github.com/sekimore/sekimore-vm) runs each zone in its own microVM and
puts a gateway VM between the zones and the network. sekimore-gw 0.5 is the gateway that runs
inside that gateway VM: one tenant per wire. It also runs on its own on a Debian host or router.

## Build and test

```
cargo test
packaging/deb/build.sh           # dist/sekimore-gw_<version>_<arch>.deb
test/netns/in-docker.sh          # the netns acceptance rows, in a privileged container
```

`test/netns/out/summary.md` lists each row as PASS, FAIL or INFO.

## Licence

Apache-2.0, see [LICENSE](LICENSE). The crates linked into the binary and their licences are
listed in [THIRD-PARTY.md](THIRD-PARTY.md), which the package installs.
