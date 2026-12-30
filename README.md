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
  ```

## Managed mode

A program on the host owns the tenants and the approved rules and gives them to the gateway. They
are in memory only: after a restart there are no tenants and nothing passes until they are given
again.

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

PUT /v1/tenants/sandbox/rules
{"config_base64": "...", "settings_base64": "...", "project": "shop", "trusted": false,
 "caller_keys": ["ports"]}
```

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
- Rules replace the ones before them at once. Open connections the new rules still allow stay;
  the others are closed.
- A stopped tenant takes no rules until it is created again. A tenant whose interface was
  replaced must be stopped or deleted first.

Before a person approves a changed `config.yml`:

```
POST /v1/requests:check
{"config_base64": "...", "approved_base64": "...", "settings_base64": "...", "caller_keys": ["ports"]}

{"ok": true, "errors": [], "others_keys": ["ports"],
 "changes": {"added": [{"key": "allow_domains", "entry": ".example.com"}], "removed": []},
 "over_ceiling": [{"key": "allow_domains", "entry": ".example.com", "whole": false,
                   "by": ["gist.example.com"], "by_count": 1}],
 "approved_error": null}
```

- It reads with the reader that applies: `ok` is whether the document would be applied, `errors`
  why not. `changes` and `over_ceiling` are `null` when there is nothing to compare.
- `others_keys` are the top-level keys that are not the gateway's, as written. Neutralize them
  before showing them; in `errors` control and invisible characters are already escaped.
- `approved_base64` is left out before the first approval. An approved copy that does not read
  any more is reported in `approved_error`, and every entry then counts as new.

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
