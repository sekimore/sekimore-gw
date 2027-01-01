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
  nothing addressed to the gateway but DNS, ping and requests for signatures. It cannot be turned off.
- DNS from the tenant's `allow_domains` and `allow_tcp` hosts; answers pointing at private,
  loopback, link-local or other special addresses, the host's own addresses (read again every 2
  seconds) or the `deny` ranges are dropped. IPv4 only.
  A host at a private address needs an entry of its own (below).
- Egress: TCP is redirected to the gateway, judged by the TLS SNI (443) or the HTTP `Host` (80)
  without terminating TLS, and connected to the name as the gateway resolves it, never to the
  address the peer chose. Plain HTTP passes one request per connection (`Connection: close`).
  TCP 22 only to hosts in `allow_tcp` (`["git.example:22"]`), at addresses the gateway's DNS
  gave that tenant for that name. Open connections are closed when new rules no longer allow
  them, when their tenant is removed, and after 10 minutes without traffic.
- For the names in `domain_handlers`, and no others, TLS is terminated and every request is judged
  (below).
- All that goes out can go through [an upstream proxy](#an-upstream-proxy).
- Credentials for model providers (Amazon Bedrock, Anthropic, OpenAI) that the zone never has:
  it has placeholders, and the gateway puts the real value on the requests (below).
- Git in a zone can sign commits and tags with a key that stays in an ssh-agent outside of it (below).
- API on a unix socket (`/run/sekimore-gw/api.sock`, for root and the group
  `sekimore-gw-admin`; with `mode: managed` that group can create, stop and delete tenants).
  The CLI reads from it:

  ```
  sekimore-gw status
  sekimore-gw tenants
  sekimore-gw config check /etc/sekimore-gw/gateway.yml
  sekimore-gw records
  sekimore-gw records tenant/sandbox/conn --last 20
  ```
- Records of what each tenant did, kept on disk (below).

## Hosts at private addresses

`allow_domains` and `allow_tcp` never open a private address, wherever an allowed name points. A
host behind a VPN or on the network of an office has an entry with its name and its range together:

```yaml
allow_private:
  - { host: git.corp.example, range: 10.20.0.0/16 }
  - { host: build.corp.example, range: 10.20.7.12, ports: [22, 443] }
```

- `host` is one whole name, no wildcard. It needs no entry in `allow_domains`; without one it is
  open in the range only, not at a public address.
- `range` is in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10, and not wider than
  /16. Write it as narrow as you can: who answers for the name chooses the host in it. A host in
  two ranges has two entries.
- `ports` are of 22, 80 and 443; 80 and 443 when left out.
- Of the answers for the name only those in the range are given and used. The address is checked
  again for each connection, and open ones are closed when the entry goes.
- Never opened, also inside a range: the networks of the zones and those the gateway's machine is
  on, the metadata addresses of clouds, 100.100.100.100 (a common VPN's own service), and `deny`. The
  machine's addresses are read again before a private one is answered or connected to; an open
  connection to one that becomes the machine's own ends within 2 seconds. A range that is all inside
  such a network opens nothing: `allow_private_closed` in the tenant's status has it. Loopback, link-local and multicast addresses
  cannot be a range.
- **The gateway cannot tell the address of the person's computer in its own network.** If it is in the
  range and the name points there, it is reached like any other. Leave it out of the range.
- In a `config.yml` (managed mode) an entry can be in `trusted.add` too, and `trusted.remove` with
  the name closes it there. `ceiling: { deny_private: true }` in the person's settings forbids all.
- Not done: signing in to a forge at a private address (`POST /v1/logins`), IPv6, other ports.

## Judged requests

By default the gateway sees the name of a TLS connection and no more. For a name with a handler it
answers TLS itself, judges each request and sends it on over a checked TLS connection of its own:

```yaml
tenants:
  - name: sandbox
    ...
    allow_domains: [pypi.org, github.com]
    domain_handlers:
      github.com: { handler: read-only }
```

| Handler | Lets through |
|---|---|
| `read-only` | `GET`, `HEAD`, `OPTIONS`, and `git clone` and `git fetch`; `git push` is refused |
| `forward` | every request; it only records them |

The zone has to trust the tenant's CA for these names: see [the bundle](#the-bundle-for-a-zones-container).

- **The CA is new after each start of the service**, and when a tenant is removed or stopped and made
  again. The key is in memory only and nothing gives it out. A reload keeps the CA. One tenant's CA is
  not good for another's names.
- **A handler judges what is sent under its name.** If the server also answers for another name that is in
  `allow_domains` without a handler, a client can connect to that one and ask for the judged `Host`
  inside TLS, past the handler and without a credential of the gateway. Give a handler to every allowed
  name of such a server.
- The certificate of the CA does not limit it to these names, and it is valid for 10 years. A zone that
  trusts it trusts whatever the gateway answers for. Put it only into the zone it is for.
- The names are exact, in lower case, and have to be in `allow_domains` (or `allow_private`) as well. They are not reachable
  over plain HTTP. With `mode: managed` the rule documents cannot have `domain_handlers`.
- The real server's certificate is checked against `/etc/ssl/certs/ca-certificates.crt`, read at start
  and on reload. If it is not good, nothing is sent and the client gets 502 with the reason.
- HTTP/1.1 only. Bodies are streamed both ways, whatever their size. WebSocket and other upgrades do not
  work. A connection is closed after 10 minutes without traffic, or 2 minutes without a next request.
- A refusal is 403 with a line of text. 421: the `Host` is not the name of the TLS connection. 400: not
  exactly one `Host`, a `Transfer-Encoding` other than `chunked`, or a path with `.`, `..`, an empty
  segment (also before a `;`), a backslash, or a `/`, `\` or `%` written with `%`. So an API that takes `feature%2Fx` in its path does not work through a handler yet.
- `Authorization` and other headers the client sends go on as they are. They are not recorded. Dropped are
  those about the connection, trailers, and `X-HTTP-Method`, `X-HTTP-Method-Override`,
  `X-Method-Override`, `X-Original-URL` and `X-Rewrite-URL`, also with `_` for `-`.
- The log has at most 20 lines a second for a tenant's requests (100 at once), and as many for refused
  ones. The next line says how many were left out, or one of its own when it has been quiet for a second.
- The hosts in `forges` have a handler of their own: see [forges](#forges).
- A handler is a Rust type in [crates/handler](crates/handler/src/lib.rs): a request in, a refusal or
  the request to send out.

## Forges

git and the API of GitHub, held to what the approved rules permit. The zone has no token: the gateway
adds the one of the person to what it let through. In a project's `config.yml`, with `mode: managed`:

```yaml
allow_domains: [github.com, api.github.com]
forges:
  - host: github.com
    log_hosts: [.blob.core.windows.net]      # where GitHub keeps the logs of jobs
    permissions: { allow: [pr:read, pr:create, ci:read, issue:read] }
    repos: [{ name: org/app, mode: read-write, push: ["me/*"], bases: [main] }]
    boards: [{ name: orgs/org/projects/3, permissions: { allow: [project:read] } }]
secrets:
  github: { to: [github.com, api.github.com], as: forge, zone: sandbox }
```

- **What the rules do not name is refused**, and nothing of it is sent: other repositories, other calls of
  the API, GraphQL of the client's own. The keys are described in
  [crates/forge/src/rules.rs](crates/forge/src/rules.rs).
- In the zone git works as usual, also with addresses like `git@github.com:org/app.git`. A refused push says
  why, in git's own words. The command `sekimore github` from the bundle does the rest; other clients find
  the calls in [crates/forge-http/API.md](crates/forge-http/API.md).
- Both hosts are judged or both are closed. If the ceiling or `trusted.remove` cuts one, the other goes too.
- The file `services.json` of the bundle names the first forge only.
- With `mode: standalone` a tenant can have `forges` as well, but there are no secrets there, so every
  request to the forge is refused, and the answer says so.
- **Memory.** What the handlers hold and work on has a limit for all zones together: 35 % of the
  machine's memory (or of what the service is limited to), at least 256 MiB and at most 1 GiB.
  `forge_memory_mib` in `gateway.yml` sets another one between these, from the next start. One zone gets
  half of it at most, and each has a part that others cannot take. A call that finds no room gets `busy`
  and can be sent again; one that can never fit gets `too_large`.
- **Clones are outside that limit**, as they are passed on and not kept. A zone can have 64 fetches and
  pushes open at once. A further one waits up to 20 seconds and is then told to try again later. Two
  zones with 500 connections each, 64 of them fetches that they do not read, took the service from 23 to
  208 MiB.
- Not tested with the real GitHub yet, only with a small server that plays it. This does it, with one
  sign-in, in two new private repositories. It needs Docker, and runs on your own machine, not in a
  container:

```
test/accept/github.sh
```

## An upstream proxy

For a network that lets nothing out but through its proxy, also one that is there only while a VPN is up.
In `gateway.yml`, with `mode: standalone`:

```yaml
upstream_proxy:
  url: http://proxy.example:8080     # https:// for one that is spoken to over TLS
  user: gateway                      # if it wants a name and a password (Basic)
  ca: /etc/sekimore-gw/proxy-ca.pem  # with https://, if no public CA signed its certificate
```

The password is not in the file. The service reads it from its credential `upstream-proxy-password`:

```
systemctl edit sekimore-gw
  [Service]
  LoadCredential=upstream-proxy-password:/root/proxy-password
```

With `mode: managed` the file has `upstream_proxy: {from_api: true}`, and the program on the host says the
rest, which is in memory only:

```
PUT  /v1/upstream-proxy          {"proxy": {"url": "http://proxy.example:8080", "user": "gateway"}}
PUT  /v1/upstream-proxy          {"proxy": null}          # there is none
GET  /v1/upstream-proxy          # which it is, and what is wrong with it
POST /v1/upstream-proxy/check    # connects to it now
POST /v1/upstream-proxy/forget   # the password is another one
```

The password is asked for on the stream of events, like [a secret of the rules](#secrets). It is 1 to 1024
bytes without control characters:

```
{"event":"proxy_password","id":"5f…","proxy":"http://proxy.example:8080","user":"gateway","answer_secs":20}

POST /v1/events/5f…/answer
{"proxy": "http://proxy.example:8080", "value_base64": "…"}      or "missing": true, and "hint"
```

- **All but [hosts at private addresses](#hosts-at-private-addresses) goes through it**: what the zones
  connect to, what the handlers send, and the sign-in to a forge. When it does not work, nothing goes out another way. The exception is DNS: the gateway goes on
  asking its own servers. With `from_api: true` nothing goes out before the host has said which it is.
- **The proxy looks every name up itself, and where it connects to is not checked.** The gateway checks
  only its own DNS's answer: a name that is at a private address there is refused and not sent to the
  proxy. One that is public there, or that the gateway's DNS does not know, can still be a host in the
  proxy's own network. The records say `"address": "looked up again by the proxy"` for the one and
  `"not checked"` for the other. Addresses instead of names, names without a dot and those under `.local`, `.internal`, `.localhost` and `.home.arpa` that the gateway's DNS
  does not know are not sent to the proxy. A wildcard in `allow_domains` is the likely way to such a name.
- The DNS answer for a name that only the proxy knows is an address of 192.0.2.0/24. It is no host's; the
  gateway goes by the name.
- To hosts at private addresses that an entry of `allow_private` opens the gateway connects itself, also while the proxy cannot be reached. Only its own DNS is asked for their names. The
  proxy's own address is one like any other: closed without an entry of `allow_private`.
- TLS and SSH go by `CONNECT`. Many proxies allow that to port 443 only, and then `allow_tcp` does not work.
- **A zone learns nothing of the proxy**: neither where it is nor what is wrong with it. That is in
  `sekimore-gw status`, the log and the records. The password and the header with it are in none of them.
- A password that the proxy refuses is shown to it once, however many connections wait, and not again for
  15 minutes or until there is another one, as accounts can get locked. Before the first plain HTTP
  request, and after one that is answered with 407, the gateway sends the proxy a `CONNECT` to port 443 of
  the same host that carries nothing: servers can say 407 as well.
- Not supported: a proxy that opens TLS itself, one on the gateway's own loopback, one that wants
  Kerberos or NTLM, PAC files, and TLS to a proxy that can do only the old RSA key exchange. Each but PAC
  files ends with an error that says so.

## The bundle for a zone's container

The files a container needs so that its programs trust the gateway and git uses it:

```
sekimore-gw bundle sandbox DIR          # on the gateway: writes the files into DIR, new or empty
sekimore-gw ca sandbox                  # the certificate alone

GET /v1/tenants/sandbox/bundle          # also with mode: standalone
{"format": 1, "name": "sandbox", "instance": "5f0c...", "folder": "/opt/sekimore/gateway",
 "files": [{"path": "ca.crt", "mode": "0444", "content_base64": "..."},
           {"path": "gitconfig", "mode": "0444", "content_base64": "..."},
           {"path": "gitconfig-signing", "mode": "0444", "content_base64": "..."},
           {"path": "allowed_signers", "mode": "0444", "content_base64": "..."},
           {"path": "services.json", "mode": "0444", "content_base64": "..."},
           {"path": "sekimore", "mode": "0555", "content_base64": "..."},
           {"path": "sekimore.licenses.txt", "mode": "0444", "content_base64": "..."}],
 "program": {"path": "sekimore", "arch": "arm64", "version": "0.5.0"},
 "env": [{"name": "GIT_CONFIG_PARAMETERS", "value": "'include.path=/opt/sekimore/gateway/gitconfig-signing'"}]}
```

DIR is a folder on the gateway's side that no container can write to, itself or above it: a link there
would be followed.

`sekimore` is [the command for the zone](#the-command-in-a-zones-container), about 4 MB,
and `program` says for which processor (`amd64` or `arm64`) and of which version. In a container with
another processor it does not run; the other files are of use there too.

No private key and no secret is in it, and nothing in it runs by itself. `env` is
for the container's environment, for every program and shell in it. It is the same for all rules. Its
one variable has git read `gitconfig-signing` after all other settings (below), also after those of a
`GIT_CONFIG_COUNT`. It is the one that `git -c` uses; in a container that has it already, add this value
after a space. The single quotes belong to the value. What takes them off (a shell without quotes around
it, a `.env` file, `ENV` in a Dockerfile, `/etc/environment`) makes every git command fail as below.
Git does not document the variable. If a git ever reads another form, **every git command** ends with
`bogus format in GIT_CONFIG_PARAMETERS`: `unset GIT_CONFIG_PARAMETERS` helps, and signing goes on as without
`env` (below). Tried with git 2.34, 2.47 and 2.55.

The container gets the files at exactly `folder`, in place of all that was there, read-only, before its
first program runs. Then, as root (Debian and Ubuntu, with the package `ca-certificates`):

```
ln -sf /opt/sekimore/gateway/ca.crt /usr/local/share/ca-certificates/sekimore-gw.crt
update-ca-certificates --fresh
git config --system --get-all include.path | grep -qxF /opt/sekimore/gateway/gitconfig ||
  git config --system --add include.path /opt/sekimore/gateway/gitconfig
```

- `--fresh`: a new CA has another subject under the same file name. Without it Ubuntu 22.04 keeps the
  old link, and programs that use OpenSSL's folder of certificates refuse the new one.
- The CA comes **in addition to** the public ones. Names without a handler show their real
  certificates and are checked as before.
- The CA itself is not limited to the names with a handler: whoever took over the gateway could vouch
  for any name in this one zone.
- `gitconfig` is for the names with a handler. It also turns their SSH addresses
  (`git@github.com:org/app.git`) into HTTPS, unless the rules open port 22 of that name. So remotes
  need no change.
- **Fetch it again and repeat the steps**, also in a container that runs
  - when the tenant has a new `instance`: after a restart of the gateway, or when it was stopped or
    deleted and made again. With `mode: standalone` `instance` is `null`: after each restart
  - after rules that change `domain_handlers`, or port 22 of such a name
  - after `git_signing` was turned on or off

  Until then exactly the names with a handler fail, with a certificate error. After `git_signing` was
  turned off every commit fails, and says so; after it was turned on none is signed.
- Programs that start later (git, curl) read the new certificate. One that runs on, such as a server or
  an editor, may keep what it read at its start, and has to be started again.
- Programs that bring their own list of CAs do not look at the system's: Node.js, and Python packages
  that use `certifi` (`requests`). They cannot reach a name with a handler unless told to use
  `/etc/ssl/certs/ca-certificates.crt`. For Node.js: `NODE_EXTRA_CA_CERTS=/opt/sekimore/gateway/ca.crt`.

## The command in a zone's container

[crates/zone-client](crates/zone-client) is `sekimore`, the command an AI agent or a person uses in
the container: `sekimore github pr list`. It is **for the evaluation** and only for the sandbox;
[Issue #18](https://github.com/sekimore/sekimore-gw/issues/18) replaces it.

- It holds no secret and no rule. The gateway judges every request and says why it refuses one.
- The first word is a service of the gateway, from the bundle's `services.json`. The gateway describes
  a service's commands, so a new service needs no new client.
- The commands of `github` have the names, options, output and exit codes of the 0.3 gateway's
  `sgw-agent github …`. What the 0.3 gateway did not have is made of the description and prints JSON.
- `sekimore guide` tells an AI agent how to work here, also what to do when a certificate is refused.
- Text of others is shown without control characters and without those that hide or turn text.
- Git calls it to sign, with `-Y` first: see [Signed commits](#signed-commits).
- Exit codes: 0 done, 1 refused or failed, 2 a mistake in the command line. A failed or pending check is
  in the output of `pr status`, not in its exit code.

The package has it as a static program for any container of the same processor, in
`/usr/lib/sekimore-gw/<version>/zone/`, and the bundle carries it.

## Managed mode

A program on the host owns the tenants and the approved rules and gives them to the gateway. They
are in memory only: after a restart there are no tenants and nothing passes until they are given
again.

Access to the API's socket (its owner and the group `sekimore-gw-admin`) is enough to create, stop
and delete tenants, and so to cut them off. Rules also need a signature (below): without the
approval key nobody can open anything for a tenant.

| Request | |
|---|---|
| `GET /v1/version`, `/v1/status`, `/v1/tenants` | also with `mode: standalone` |
| `GET /v1/tenants/{name}/bundle` | the files for the zone's container (above) |
| `PUT /v1/tenants/{name}` | create a tenant, or start a stopped one. Closed until it has rules |
| `PUT /v1/tenants/{name}/rules` | put approved and signed rules in force, as a whole |
| `POST /v1/requests:check` | what a requested `config.yml` would change (also with `mode: standalone`) |
| `POST /v1/tenants/{name}/stop` | drop its rules, close its connections, take its interface down |
| `DELETE /v1/tenants/{name}` | the same, and delete its namespace; the interface is parked |
| `GET /v1/events`, `POST /v1/events/{id}/answer`, `POST /v1/secrets/{name}/forget` | [secrets](#secrets) |
| `GET /v1/tenants/{name}/credentials`, `PUT`, `DELETE /v1/tenants/{name}/credentials/{credential}` | [model credentials](#model-credentials) |
| `POST /v1/logins` | [sign in to a forge](#signing-in-to-a-forge) |
| `GET`, `PUT /v1/upstream-proxy`, `POST /v1/upstream-proxy/check`, `/forget` | [an upstream proxy](#an-upstream-proxy) |

```
PUT /v1/tenants/sandbox
{"mac": "02:00:5e:10:01:01", "address": "10.100.1.1/24",
 "peer": {"mac": "02:00:5e:10:01:02", "address": "10.100.1.2"}, "label": "shop.sandbox"}

201 (200 if it was there already)
{"name": "sandbox", "instance": "5f0c...", "token": "a71e...", "state": "up", "rules": false, "applied": null, ...}

PUT /v1/tenants/sandbox/rules
{"instance": "5f0c...", "token": "a71e...",
 "config_base64": "...", "settings_base64": "...", "project": "shop", "trusted": false,
 "caller_keys": ["ports"], "approval_id": "4f4e67c", "signature_base64": "..."}

200
{"name": "sandbox", "instance": "5f0c...", "revision": 1, "project": "shop", "trusted": false,
 "own_section": true, "approval_id": "4f4e67c", "key": "ed25519:...", "token": "09bd..."}

POST /v1/tenants/sandbox/stop      {"instance": "5f0c..."}     200, the tenant's row
DELETE /v1/tenants/sandbox         {"instance": "5f0c..."}     200, {"name": "sandbox", "deleted": true}

GET /v1/tenants
{"tenants": [{"name": "sandbox", "instance": "5f0c...", "token": "09bd...", "state": "up", "rules": true,
              "applied": {"revision": 1, "at_unix": 1700000000, "project": "shop", "trusted": false,
                          "approval_id": "4f4e67c", "key": "ed25519:..."}, ...}],
 "leftovers": [{"name": "old", "netns": "gwt-old"}]}
```

- `instance` is a new value each time a tenant is created or started again, also after a restart
  of the gateway. `token` stands for the rules in force: a new random value at each create and start
  and after each apply, which returns the next one; a refusal does not change it. `null` while the
  tenant is not running, and while it is being stopped, when `state` can still be `up`. If either is not what is there, the answer is 409 and nothing changes: a
  request that arrives late does not undo a newer one. Read the tenant again and decide again.
- `revision` counts the applies, for people to read. Nothing is decided by it. Nor by `label`, which
  is not signed either: whoever creates the tenant can write anything there.
- `leftovers` are namespaces an earlier run left. Create the tenant again, or delete it with
  `{"instance": null}`.
- A refusal is `{"error": "<one line, plain ASCII>"}`: 400 for a request that is not well
  formed, 403 for rules without the right signature, 404 for no such tenant, 409 as above, 422 for a document that is refused, 503 for a
  check when eight are under way (send it again later; the other requests do not wait for checks).

`config_base64` is the approved copy of the project's `config.yml`:

```yaml
schema: 1
allow_domains: [pypi.org, .pythonhosted.org]
allow_tcp: ["git.example:22"]
git_signing: true                 # git can sign, with the key the person's settings name
trusted:                          # what differs for the trusted zone
  add: ["*.cloud.example", "deploy.example:22"]
  remove: [pypi.org]
```

`settings_base64` is the person's own document (`{}` for none; leaving it out is an error):

```yaml
schema: 1
ceiling:
  deny_domains: [gist.example]    # nothing opens these, on any port
  deny_private: true              # nor any host at a private address
projects:
  shop:
    trusted: { add: [status.example] }
git_signing: { key: "SHA256:..." }  # as `ssh-add -l` shows it
```

- A tenant with `trusted: true` gets the project's `trusted` difference and then the person's.
  Each first removes, then adds. The ceiling is judged last.
- A document that does not read, or has a key the gateway cannot enforce, changes nothing.
  `caller_keys` names the top-level keys the caller reads itself.
- A document has at most 256 KiB, 2000 entries, 20,000 signs that can divide values (`,`, and `-`,
  `?` or `:` before a space or the end of a line) and 250 of `[` and `{`, also counted in comments
  and quotes; YAML anchors, aliases and directives are refused. The costliest document found within
  that takes about 0.02 s and 12 MiB to read. `gateway.yml` has the same limits, with 1 MiB and
  1000 brackets.
- Rules replace the ones before them at once. Open connections the new rules still allow stay;
  the others are closed.
- A stopped tenant takes no rules until it is created again. A tenant whose interface was
  replaced must be stopped or deleted first.

### The approval signature

The program that keeps what a person approved has an Ed25519 key. The gateway has the public part,
in `gateway.yml`:

```yaml
mode: managed
approval:
  keys: ["ed25519:<base64 of the 32 bytes>"]     # up to 4
```

- Only who may write that file (root) can change the keys. Nothing in the API can.
- Without a key every apply is refused (403), `status` is `degraded` and says so. There is no
  setting that turns the check off.
- To change the key:
  1. add the new one, `systemctl reload`, and sign with it from then on
  2. take the old one out, `systemctl reload`
  3. look at `sekimore-gw status --json`: `approval_keys` must not have the old one any more. A file
     with a mistake anywhere is refused as a whole and **the old key stays**; `status` then is
     `degraded` and says `last reload failed` with the reason.
- Once the key is out of that list nothing it signed is put in force, also not an apply that was
  under way. Rules already in force stay: if the key was stolen, apply the rules again or stop the
  tenants. `applied.key` says which key it was.
- Copy the key with care: about half of all 32 bytes are nobody's key, and the gateway cannot tell.
  Every signature is then refused with 403; compare `approval_keys` with the public key you sign for.
- `GET /v1/version` has `approval_schema`, the formats of the signed message the gateway takes
  (now 1); a gateway without it does not take signatures. `GET /v1/status` has `approval_keys`.

Signed is the concatenation of these fields, each after its length in bytes as 8 bytes, the
highest first. Text is UTF-8. The signature is plain Ed25519 (RFC 8032) over all of it, 64 bytes.
Base64 is everywhere the standard alphabet with padding.

| Field | |
|---|---|
| format | `sekimore-gw approved rules v1`. If the key signs anything else, that must not begin like this: start it with a name of its own, in the same way |
| tenant | the name in the path |
| wire, four fields | `mac`, `address`, `peer.mac`, `peer.address` the tenant is meant to have: MACs in lower case, `address` with the prefix length |
| `instance` | from the answer to the create, or `GET /v1/tenants` |
| `token` | from the answer to the create or the last apply, or `GET /v1/tenants` |
| `approval_id` | 1 to 128 of `A-Z a-z 0-9 - _ . : @ /`. The gateway shows and records it, no more |
| `project` | |
| `trusted` | `true` or `false` |
| `caller_keys` | first a field with their number, decimal, then one for each, in the order of the request |
| config | the bytes of the approved copy, not their base64 |
| settings | the bytes of the person's document |

[test/netns/approval-vectors.json](test/netns/approval-vectors.json) has requests with their message
and signature, [test/netns/approval.py](test/netns/approval.py) a signer in 20 lines.

- **Sign what you hold, not what you are told.** Take the wire and the documents from your own
  records and only `instance` and `token` from the gateway. The gateway puts in the wire the
  tenant really has, so rules meant for one wire do not apply to another that was given its name.
- **A signature is good once.** `token` is random and new at each create, start and apply. So a
  signature made earlier is refused after any later apply, after a stop or delete, after a restart,
  and by another gateway. None can be had in advance: nobody can tell the next token.
- **So sign again for each apply**, also after a restart, when the tenants are created again: the
  approval is the same, the signature is new, and the program needs its key then, without a person.
  On 409, read the tenant again and sign for what is there now.
- Changed settings need a new signature like a changed `config.yml`, also what `held_back` lists.

Not prevented:

- Who holds the private key, or is root where the gateway runs, can apply anything.
- Who can reach the API can stop and delete tenants, or make one on a wrong wire: closed, not open.
- Who can change what the gateway and the program say to each other can
  - keep a signed request back and send it later, as long as nothing else was applied and the tenant
    was not stopped. If a request went unanswered, take it as one that can still come into force
    until another apply is answered with 200
  - say that rules were applied, or a tenant stopped, when that is not so: narrower rules then do not
    get there, and the wider ones that were approved before stay
  - show the instance and token of another gateway that has the same key and the same tenants on the
    same wires. Give each gateway a key of its own

  but not have rules applied that were not signed for the state the tenant is in.
- If the memory of the running gateway is put back to an earlier state (a snapshot of its VM), what
  was signed after that state is good again. Start the service anew after that.

### Checking a request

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
- For `forges` there are lines that no entry has: what reaches a host of the forge and is judged by nobody
  (SSH at port 22, names below it by a wildcard), and a zone in which the forge is closed as a whole,
  because one of its two hosts is not allowed there.
- With `"forges_together": true` in the request the lines of `forges` are not in `added` and `removed`, but
  in `changes.forges`: each text once, with all it is said of. A screen can so say once what is equal for
  several repositories, and first what can do harm:
  ```
  {"names": ["org/app", "org/site"],
   "lines": [{"host": "github.com", "subject": "repository", "of": [0, 1], "text": "push main",
              "what": "push", "added": true, "effect": "opens", "weight": "harm"}]}
  ```
  `of` are places in `names`. `subject` is `repository`, `board`, or `forge` for the forge as a whole, with
  no names. `what` is a permission or a setting, and the `text` begins with it or is more in words.
- `weight` is `harm` or `ordinary`; take any other, and a missing one, as `harm`. `harm` have merging and where a merge goes, approving pull requests and resolving their threads,
  starting workflows, releases, deleting, force push, tags, signing that is not required and who may sign,
  the hosts the credential goes to, what nobody judges, and a limit that goes away. A push has it unless it is to a
  folder of branches (`me/*`) that is not a base of pull requests and not called `release` or the like, in a
  repository where nobody may merge, delete or force push: which branch is the default one is not in the rules.
- A push, a label or a comment can start workflows of the repository. That is not in the weights.
- Of the lines in `added` and `removed` those that open a host at a private address have
  `"weight": "harm"`, also a `trusted.remove` that ends and so opens one again: show them first. The
  other lines there have no `weight`. An entry reads `git.corp.example in 10.20.0.0/16`, with
  ` on ports 22, 443` when it names them.
- `over_ceiling` and `held_back` are about every entry of the document, changed or not. `whole`:
  nothing of the entry is left; otherwise a part of its wildcard is cut.
- `held_back` are the entries that do nothing, or less than they say, because of the person's own
  settings (`by`): those remove them in the trusted zone, or name no key for `git_signing`. They start
  to work when the person changes that, without another approval (but with a new signature): show them
  to who approves.
- `others_keys` are the top-level keys that are not the gateway's. Show `shown`, compare `key`:
  that one is as written and can hold anything. `callers` is whether `caller_keys` has it.
  Everything else in the answer has nothing that acts on a terminal. It is plain ASCII, but for the
  patterns of branches and tags in the lines of `forges`: they can have letters of any alphabet, which may
  look like another letter or like nothing, and those written from right to left can change the order in
  which the text around them is shown. Show all but plain ASCII by its number.
- `approved_base64` is left out before the first approval. An approved copy that does not read
  any more is reported in `approved_error`, and every entry then counts as new.

## Secrets

With `mode: managed` the gateway can add a secret to the requests to a host, so that the zone does not
have it. The project's `config.yml` names it and never has the value:

```yaml
allow_domains: [registry.npmjs.org]
secrets:
  npm_token:
    to: [registry.npmjs.org]     # whole names in lower case, each allowed for that zone
    as: bearer                   # or basic:USER, or header:NAME
    zone: sandbox                # or trusted, or both
  github:
    to: [github.com, api.github.com]
    as: forge                    # both are the git and API hosts of an entry in `forges`
    zone: both
```

- **A host with a secret gets the handler `read-only`**: the zone can read everything there that the
  secret can read, and send nothing but GET and HEAD. The line a person approves says so. The zone needs
  the tenant's CA for it (see above). **This does not mean that it cannot get something to write with**: some
  registries give a token for pushing in the answer to a GET (`/token?scope=…push`). Give it a secret that
  can only read.
- **A forge's token needs `as: forge`.** By itself it reaches every repository and project its owner can
  reach, not only those in `forges`. It is the gateway that holds the zone to the rules: it adds the token
  only to what the handler of that forge sends for a permitted operation. The line a person approves says so. It goes to the git and API hosts in
  `forges`, never to `log_hosts` or a name below them, and redirects are not followed. The hosts of GitHub
  are refused in any other way. Another forge that is not in `forges` is not recognized: do not put a
  token for one here.
- What the zone sends as `Authorization`, or in the header the secret goes into, is dropped. So are `Range` and
  `Accept-Encoding`.
- **The response is searched for the value**, headers as well: as it is, in base64 and in hexadecimal, also
  with escapes as in URLs, JSON and HTML (each up to twice), broken by line ends or blanks, in UTF-16, and
  in capitals. A compressed response is refused with 502.
- **A server that says it back in another form gives it to the zone**: reversed, in base32, encrypted, base64
  of base64, or in parts with something else between them. That the host does not do so is part of the
  approval.
- **The last part of a response is late.** Until its end the gateway holds back 1 KiB (more for a secret of over
  about 50 characters: up to 16 times its length), always the same amount, so that a zone cannot measure how much of a
  guess is right. In a stream that stays open, such as server-sent events, an event arrives when that
  much more has come. `Content-Length` and trailers are left out.

The gateway cannot connect to the host. The host opens a stream and answers by the id:

```
GET /v1/events
{"event":"listening"}
{"event":"secret","id":"5f…","tenant":"sandbox","instance":"…","project":"shop","name":"npm_token","reason":"needed","answer_secs":20}
{"event":"alive"}

POST /v1/events/5f…/answer
{"tenant": "sandbox", "name": "npm_token", "value_base64": "…"}      or "missing": true
```

- Skip events you do not know. `alive` comes every 15 seconds. The stream ends when another one is opened,
  when the client closes its side, or when it does not read.
- The gateway asks when a request needs the value and it has none, and only for names in the rules of that
  tenant. Many requests at once ask once. `reason` is `rejected` after the server answered 401; that is
  asked at most every 30 seconds.
- **No value, no request**: when it is missing, nobody listens, or no good answer comes within 20 seconds,
  nothing is sent and the zone gets 403 with the reason. The first answer closes a question, also a
  wrong one; a late or second one gets 404.
- `"hint": "…"` next to `"missing": true` is what the person can do, such as the command to sign in. The
  zone reads it with the refusal, also in git and `sekimore github`: as one line, only printable ASCII,
  cut to 200 characters.
- When nobody listens or no good answer comes, the zone is told that the host does not answer, and not to
  sign in. For a forge that is 503, in its API with the kind `no_answer`.
- After `"missing": true` the gateway says so for 30 seconds before it asks again, or until `forget`.
- A value is 12 to 8192 visible ASCII characters without `%`, `\`, `"` and `&`. Better take one of 24 or
  more: a zone that has a server repeat its guesses many times can measure when the last 8 characters
  of a value with 12 to 16 are right.
- An answer the zone does not read stays in buffers, about 0.4 MiB for each connection. Two zones with 500
  such connections each took the service from 7 to 394 MiB. A few seconds after they end it has 19 MiB,
  unless memory is locked (below).
- `POST /v1/secrets/{name}/forget` when the value is another one or is gone: the next request asks again. An
  answer to a question from before it is not used.
- Values are in memory only, and dropped when other rules are applied and when the tenant stops. The
  service writes no core dumps. If the machine has a swap device, it locks all of its memory before it
  asks for the first secret, and then gives none back: up to 1.8 GiB were measured with very large rules.
  **An image for the gateway must have no swap.** If memory cannot be locked, it asks for no secret, and
  `sekimore-gw status` and `GET /v1/status` say so from the start. Memory is overwritten when it
  is freed, that of the buffers of TLS and HTTP as well.
- Logs and records have the name, never the value.

## Model credentials

With `mode: managed` the agents in a zone can use a model provider with a credential the zone does not
have. The project's `config.yml` says which, for which hosts and zone:

```yaml
allow_domains: [bedrock-runtime.us-east-1.amazonaws.com, bedrock.us-east-1.amazonaws.com, api.anthropic.com]
model_credentials:
  bedrock:
    to: [bedrock-runtime.us-east-1.amazonaws.com, bedrock.us-east-1.amazonaws.com]
    as: aws-sigv4             # AWS credentials: requests are signed again
    zone: sandbox             # the default; or trusted, or both
  anthropic:
    to: [api.anthropic.com]
    as: header:x-api-key      # or bearer, for Authorization: Bearer
```

The program on the host gives the value, and gives it again before it expires:

```
PUT /v1/tenants/sandbox/credentials/bedrock
{"instance": "5f0c...", "kind": "aws-sigv4", "region": "us-east-1", "expires_unix": 1767225600,
 "hosts": ["bedrock-runtime.us-east-1.amazonaws.com", "bedrock.us-east-1.amazonaws.com"],
 "access_key_id": "...", "secret_access_key": "...", "session_token": "..."}

PUT /v1/tenants/sandbox/credentials/anthropic
{"instance": "5f0c...", "kind": "header", "expires_unix": 1767225600, "hosts": ["api.anthropic.com"],
 "value": "..."}
                                  (a bearer: "kind": "bearer", "token": "...")

200, and the same row for each in GET /v1/tenants/sandbox/credentials:
{"name": "bedrock", "kind": "aws-sigv4", "region": "us-east-1",
 "hosts": ["bedrock-runtime.us-east-1.amazonaws.com", "bedrock.us-east-1.amazonaws.com"],
 "state": "set", "expires_unix": 1767225600,
 "placeholders": {"access_key_id": "ASIA...", "secret_access_key": "sekimore...", "session_token": "sekimore-placeholder-..."}}

DELETE /v1/tenants/sandbox/credentials/bedrock     {"instance": "5f0c..."}
```

- **Give the zone the placeholders**, as `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
  `AWS_SESSION_TOKEN`, or as `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` and the like. They are there
  before any value, and stay the same when the value is renewed, until the tenant is created again.
- **The value is in memory only**, like a [secret](#secrets): for the instance it was given to. A stop, a
  delete and a restart of the service drop it, and so do rules that no longer have the name or have it
  with another kind, region, header or set of hosts. Other rules keep it.
- **The host says which hosts it gives the value for** (`hosts`): all those of the rules in force, no
  other, or the value is not taken (422). So rules approved later cannot send it elsewhere: the host
  gives it again for the new hosts, or not.
  The host takes `hosts` from its own settings, not from the answer of `GET`: copied from there, the
  check means nothing. No value is in the log, the records, the API's answers or its
  errors.
- **Only a request with the placeholder gets the value**, in place of it, at a host in `to`. The header
  must be exactly the placeholder (`Bearer ` and the placeholder for `bearer`), once. A request without
  one goes as it is: a person who signed in inside the container is not changed.
- **A placeholder on its way to another host is refused** (403) and logged, in the headers or the URL:
  at the hosts whose TLS the gateway terminates, and in plain HTTP. **To any other host it goes
  unseen**, with TLS that passes as it came. A placeholder is no secret; the value never goes there.
- **Each value has an expiry**, at most 7 days ahead. After it nothing is sent: the zone gets 403 that
  says so, the log has one line for it, and `state` is `expired` until the host renews it.
- **At Amazon Bedrock only model calls pass**: `POST /model/{id}/invoke`, `invoke-with-response-stream`,
  `converse`, `converse-stream` and `count-tokens`, and `POST /openai/v1/responses`, at
  `bedrock-runtime`; `GET` and `HEAD` of `/foundation-models` and `/inference-profiles` and one of them at
  `bedrock`. Everything else of Bedrock is refused, with any kind: a role's credential can do much more
  there. The path is read the way AWS reads it: split at `/`, then each segment decoded once, so that the
  id of a model can be an ARN with `%2F` in it.
- **At Bedrock every request must be signed with the placeholders** (or carry the placeholder bearer):
  the zone's SDK signs as usual, the gateway checks the shape of the signature (the placeholder access
  key, the region, the service, the session token) and signs again with the value. Other `x-amz-*`
  headers of the zone are dropped: AWS would read them as parameters, unsigned. A signature in the
  query is refused. The hash of the body is the one the SDK sent in `x-amz-content-sha256`, checked as the
  body passes (a body that does not match never ends, so the request is never whole), or, without it,
  computed from the whole body, which is held for that: at most 32 MiB, and 64 MiB for a tenant at once.
- **Responses are searched for the value**, headers and body, but for 2xx streams of events (Bedrock's
  event stream, server-sent events), which pass as they come: a provider that says the value back in
  one gives it to the zone.
- `aws-sigv4` is only for `bedrock-runtime.REGION.amazonaws.com` and `bedrock.REGION.amazonaws.com`, of
  the one region. A host has a secret or a model credential, not both.

## Signing in to a forge

The token for GitHub comes from OAuth's device flow: a person opens a page and types a code. A program on
the host starts it and keeps the token; the gateway talks to the forge and keeps nothing.

```
POST /v1/logins
{"name": "github", "host": "github.com", "client_id": "…", "scopes": ["repo", "project", "security_events"]}

{"event":"device","url":"https://github.com/login/device","code":"ABCD-1234","scopes":[…],"expires_secs":900,…}
{"event":"alive"}
{"event":"value","value_base64":"…","scopes":[…],"missing_scopes":[],"extra_scopes":[],…}
{"event":"who","login":"octocat","note":null}
```

- The answer is on this connection only. Close it to stop: then the token, if there was one, is gone.
- **Throw a line without its line end away**: the connection broke in it, and what is there of a `value`
  can be the whole token. Tell the person then that an unused token may be left on the forge. The same
  if the connection ends before `value` or `failed`.
- The log and the records say `handed over` once the token was written to the connection. That the client
  read it is not known here.
- Instead of `value`: `{"event":"failed","why":"…"}`. `alive` comes every 15 seconds; skip events you do not know.
- One sign-in at a time for each `name`: a new one ends the old one. 8 in all (429).
- Make sure that a token can be stored before you start: nobody else has it once it is issued.
- Show the person `scopes` and `client_id` before they open the page. They come from the person's own
  settings; a project's `config.yml` cannot set them.
- Tell them too what the token can do by itself: with these scopes it reaches every repository and project
  the person can reach. It is the gateway that holds a zone to the approved rules.
- Store the token, then `POST /v1/secrets/{name}/forget`: it counts from the next request. If it cannot be
  stored, say so and drop it, and revoke it on the forge.
- `login` is null if the API did not say whose token it is, and `note` says why.
- The page has to be on `host` itself, over https. The forge is asked at most every 5 seconds, and more
  slowly when it says so.
- `host` has to resolve to a public address, like every destination. A server at a private address
  cannot be reached in this version.

**Tokens are limited.** GitHub keeps 10 tokens for one user, app and set of scopes. One more ends a token
that was never used, or else the one that was not used for the longest time. Every program that signs in
with the same client ID counts, so many sign-ins on one account can end a token of an installation that is
seldom used. An own client ID keeps them apart.

### For administrators

An own client ID is needed for each GitHub Enterprise Server, and possible for github.com:

1. On that server, register an OAuth app: Settings, Developer settings, OAuth Apps. The callback URL is not
   used; write the address of the server.
2. Switch on **Enable Device Flow** in the settings of the app.
3. Give people the client ID. It is not a secret, and no client secret is needed.

An organization on github.com can restrict OAuth apps. The sign-in then works, and requests to that
organization's repositories are refused until an owner of the organization approves the app (organization
settings, Third-party access).

## Signed commits

Git in a zone can sign with a key of a person's ssh-agent. The zone gets signatures, never the key.
It is off until both name it: the project (`git_signing: true` in the approved `config.yml`) and the
person (the key's fingerprint, in the settings). With `mode: standalone`:

```yaml
tenants:
  - name: sandbox
    ...
    git_signing: "SHA256:..."
```

The gateway then answers the ssh-agent protocol on TCP port 15002 of its address on the wire:

- It shows that one key, whatever else the agent holds, and signs git's commits and tags with it.
  Refused is everything else: other keys, ssh logins, signatures for other purposes, adding or removing
  keys.
- The key is Ed25519, ECDSA P-256 or P-384 (also of a security key), or RSA of 2048 to 8192 bits. The
  gateway checks each signature before it hands it out, and cannot do so for others, such as P-521.
- **A signature says that the zone asked, not that a person looked.** Whatever runs in the zone can have
  anything signed that git calls a commit or a tag, for any repository, also under another name. Use a
  key for this only, and add it with `ssh-add -c` to be asked each time.
- A tenant with `trusted: true` does not get the port.
- In the container the [bundle](#the-bundle-for-a-zones-container) sets git up: every commit is signed,
  and every tag with a message (`git tag -m`; with `-a` git wants `-s` as well). No setting and no variable
  of the person is needed. The container needs `ssh-keygen` (`openssh-client` on Debian;
  one in `/opt/sekimore/libexec` is used before it)
  and git 2.34 or later; 2.34 itself (Ubuntu 22.04) signs with Ed25519 and RSA keys only. A repository or a
  user can turn it off with `commit.gpgSign = false`, and for one commit
  `git -c commit.gpgSign=false commit` does.
- **A `.gitconfig` that came from the host is no obstacle.** `user.signingKey` often names what the
  container does not have: a `.pub` file, a GPG key, a key as text. The gateway's key signs then. A key
  the container does have is used instead: a private key in a file, or one in an agent at
  `SSH_AUTH_SOCK` there. When that agent does not answer within 3 seconds the gateway's key signs, and git
  does not show the line that says so. Which key signed a commit: `git log --show-signature -1` prints its
  fingerprint. The gateway's is the one in the person's gateway settings.
- Without the bundle's `env` three settings of a person still win and make commits fail: take
  `gpg.format`, `gpg.ssh.program` (1Password sets it) and `gpg.ssh.defaultKeyCommand` out of the
  container's `~/.gitconfig` then.
- **A repository that is signed with GPG on purpose gets the gateway's key instead**, without a word:
  `gpg.format = openpgp` does not count here. `git log --show-signature` shows it: `Good "git" signature`
  is from here, `gpg:` from GPG. With a GPG key in the container, keep GPG for one commit with
  `git -c gpg.format=openpgp commit`; for a repository set `gpg.format = openpgp` in it and work in a shell
  without the variable (`unset GIT_CONFIG_PARAMETERS`).
- **When it cannot be signed, `git commit` fails** and says why. Git may add that `user.signingKey` is
  missing: do not set it. After a refusal of the person, ask them before you try again.
- **What git shows inside a zone proves nothing**: code there can put an `ssh-keygen` or a `git` of its own
  first in the `PATH`. Check signatures outside of the zone.
- `git log --show-signature` says whose key it is, and "No principal matched": neither git nor the gateway
  knows the person. For `git verify-commit` to succeed, add the key to a list of your own:

  ```
  echo "me@example.com $(/opt/sekimore/gateway/sekimore -Y key | sed 's/^key:://')" >> ~/.allowed_signers
  git config --global gpg.ssh.allowedSignersFile ~/.allowed_signers
  ```

The agent is reached over a stream that the host opens: a program there connects to
`/run/sekimore-gw/signing.sock` (root only), takes one request of the agent protocol at a time and
answers it. A new connection replaces the one before and closes it; a request that waits there fails at once. That program should check the requests too
(`crates/signing` is the filter). `signing.agent` in `GET /v1/status` is whether a stream is there;
without one a commit fails at once. If the end of the stream does not come through (a VM's vsock can hold
it back until something is written), it stays true until the next request, which fails, or the next stream. The gateway closes the stream when an answer is late, does not fit
its request or came unasked; the program then opens a new one.

Each tenant has

- 16 connections that are served at once; more wait
- one request at a time with the agent or waiting for it, in turn with the other tenants. When those are
  slow it waits, and is not refused
- 200 requests at once and then 4 a second (a commit is three), and 2,000 signatures in the 24 hours
  from the first one; all tenants together have 8,000. The counts are in memory: that of a tenant
  starts anew when it is created again, and all do when the service restarts. A bound that holds has to
  be in the program on the host
- after the agent declines or does not answer within 40 seconds: a pause of 2 seconds, doubled each
  time up to 5 minutes. The other tenants go on

Turning it off closes the port and its connections at once; a signature that comes after that is not
handed out. Every signature is in the records of the tenant (stream `conn`) and in the log, with the hash
of what was signed; it is not known whether that was a commit or a tag. **These records are not proof
that there were no others**: a signature is handed out also when its record cannot be written, and a zone
with much traffic pushes the oldest records out. The program on the host should keep the strict list.

A client can ask why it was refused, with an extension of the agent protocol named `why@sekimore-gw`:
the reason is the one in the records, such as that the agent does not show the key.

## Records

What each tenant did, and what was done to the tenants, as numbered JSON lines under
`/var/lib/sekimore-gw/records`. Also with `mode: standalone`.

| Stream | |
|---|---|
| `tenant/<name>/dns` | names asked for, the answer and why; `forwarded` if an upstream was asked |
| `tenant/<name>/conn` | connections: `deny` (nothing left the gateway), `fail` (allowed, but not connected), or `allow` (written before the first byte goes on) and `end` with the bytes. For names with a handler also `request` with the operation, `request refused` and `request failed`. A refusal by the handler of a forge has the operation, if it is one the gateway knows, and the repository or board that was asked for: also one that is not in the rules, if it has the form of such a name, cut to 140 characters. When the handler asks the forge itself: `send` before the first packet and `sent` at the end, with the operation, the host, what in `forges` it is about, the name of the secret, the status, the bytes and what went wrong; and `request answered` with the status and bytes the zone got. `signature` for each one asked for (above) |
| `tenant/<name>/guard` | what the wire guard dropped, counted every 10 seconds |
| `tenant/<name>/first` | where it went and what it was refused, each once (below) |
| `gateway/manage` | tenants created, stopped, deleted; rules applied or refused; starts and stops of the service |

```
GET /v1/records
{"streams": [{"source": "tenant/sandbox.5f3a09c1", "tenant": "sandbox", "stream": "conn", "live": true,
              "deleted": false, "oldest": 1, "newest": 7, "bytes": 1204, "limit": 67108864,
              "lost": 0, "error": null}, ...]}

GET /v1/records/tenant/sandbox/conn?after=5&limit=100
{"source": "tenant/sandbox.5f3a09c1", "stream": "conn", ...,
 "records": [{"seq": 6, "at_unix_ms": 1798675322005, "event": "deny", "conn": 3, "kind": "tls",
              "orig": "198.51.100.10:443", "name": "denied.example",
              "reason": "denied.example is not in allow_domains"}, ...],
 "next": null, "damaged": 0}
```

- A tenant that is deleted and created again gets a new `source`; the records of the earlier one
  stay under theirs. `tenant/<name>` means the one that is there, or else the last one. To read on,
  use the `source` of the answer. A restart, or a stop without deleting, does not change it. After a
  restart, `DELETE` also ends the source of a tenant that was not created again, even if it answers
  404 because nothing else is left of it. With `mode: standalone`, a tenant taken out of the file
  while the service is stopped is not known as deleted: if the name comes back, it goes on in the
  old streams.
- `next` is what to send as `after` for the page that follows, `null` on the last one. A page has
  at most 1000 records (100 without `limit`) and 1 MiB. Four are read at a time; more get 503.
- `seq` goes on across restarts and is used once in a source; order by it, not by the time. An
  `after` above the newest record gets 409: what you read before is not of this stream.
  `start` marks a new making of the tenant, with its `instance`.
- Not recorded, but for those names: HTTP paths, queries, headers and bodies, and the text of rule documents. A `Host`
  with more in it than a name is recorded as `null`. All text is printable ASCII, the rest escaped.
- `"private": true` is with a private address that was answered or connected to.
- Recording never holds up traffic or decides about it. What is over the rate of a stream, or finds
  the disk full or not answering, is left out and counted: in `lost`, in the status, and by a
  record `lost` in the stream once it can be written (`passed`: it had left the gateway; `stayed`:
  refused, or answered from the cache). While records cannot be written the status is `degraded`;
  the log says when that begins and ends.
- `gateway/manage` and `first` are synced to the disk at each write; of the others a power failure
  can take the last half minute.

### How long they last

- `dns`, `conn` and `guard` have up to 64 MiB each, all together 512 MiB (`records:` in
  `gateway.yml`); the oldest segment goes first. A tenant fills only its own streams.
- What left the gateway may take 100 records a second (2000 at once), what did not 20 (1000 at
  once); a record above 256 bytes counts for its length. So a tenant can write 0.75 MiB to a stream
  at once and then 1 MiB in 34 seconds, whatever it sends:

  | Tenants there | Each stream, at most | if deleted ones left much | A flood pushes that out in |
  |---|---|---|---|
  | 1 | 64 MiB | 64 MiB | 35 minutes |
  | 2 | 64 MiB | 36 MiB | 35 or 20 minutes |
  | 4 | 36 MiB | 17 MiB | 20 or 9 minutes |
  | 64 | 1 MiB | 1 MiB | seconds; what stays is `first` |

- `first` is never pushed out by the tenant. It has one record for each verdict, kind, name (or
  address, without one) and port: of questions up to 2048 allowed and 1024 refused, of connections
  as many again, none of which takes room from another. More are counted in `lost` (how often
  something was not listed, not how many names) and by `over` records. Names once listed are not
  listed again after a restart or when the rules change; one that was refused and is allowed later
  is listed as both.
- With a wildcard a tenant can make up any number of allowed names. So `first` also has `rule`
  records, for each entry of the rules that was used: questions, connections, bytes sent and
  received, and about how many names are not listed. One is written each time the bytes sent (from
  64 KiB) or the names not listed have doubled, so the last one is right within a factor of two,
  and a last exact one when the tenant is deleted. After 646 of them no more are written for
  doubling; each rule then still has one for the next stop of the service and the one for the
  deletion. A stop loses nothing of the sums; `kill -9` loses what came since the last record. The
  bytes of a connection count when it ends. Rules after the first 645 are summed up as `(others)`.
- The records of deleted tenants stay until there are more than 192 of them (one without any record does not count) or the ones that are
  there need the room: at most half of all of it, and `first` of a deleted one only for the
  4 MiB and 1 MiB a stream that each of 64 tenants always has.

## Limits

- Without terminating TLS (all names without a handler) the gateway sees only the SNI. A client can send an allowed SNI and a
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
