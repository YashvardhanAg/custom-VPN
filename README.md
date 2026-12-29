# custom-VPN
A custom VPN implementation in python.

# vpn.py — Userspace Noise-based IPv4 VPN

A single-file, Linux-only Layer-3 VPN in Python. It moves IPv4 packets between a TUN
interface and a UDP socket, securing them with a **Noise IK** handshake and
**ChaCha20-Poly1305** transport encryption. It supports static or dynamically leased
tunnel IPs, multiple server peers, split and full tunneling, DNS configuration, NAT,
and live peer reloads.

> Educational / prototype project. It has a unit-test suite but has not been
> independently audited. Do not expose it to untrusted networks without review.

---

## Table of contents

- [Features](#features)
- [Project layout](#project-layout)
- [Requirements](#requirements)
- [Installation](#installation)
- [Key generation](#key-generation)
- [Quick start](#quick-start)
- [CLI reference](#cli-reference)
- [Peer configuration (`peers.json`)](#peer-configuration-peersjson)
- [Lease file format](#lease-file-format)
- [How it works](#how-it-works)
- [Wire protocol](#wire-protocol)
- [Timers and constants](#timers-and-constants)
- [Running the tests](#running-the-tests)
- [Security notes and limitations](#security-notes-and-limitations)

---

## Features

- **Mutual authentication** with pinned X25519 static keys via `Noise_IK_25519_ChaChaPoly_SHA256`.
- **Forward-secret session keys** derived by Noise, used with `ChaCha20-Poly1305` AEAD.
- **Replay protection**: 64-packet sliding window for transport, monotonic timestamp
  for handshakes, cached handshake replies for retransmissions.
- **Session lifecycle management**: `PENDING → ACTIVE → RETIRING`, rekey and hard-expiry
  thresholds, stale-session reaping.
- **Endpoint roaming**: an authenticated peer's UDP endpoint moves only on a higher
  packet counter.
- **Multi-peer server** with per-peer keys, policies, routes, and traffic limits.
- **Static or dynamic tunnel IPs**; dynamic mode hands out leases from an `IPPool`
  and optionally persists them to a JSON lease file.
- **Split tunneling** (explicit `--route`) and **full tunneling** (`--full-tunnel`,
  hijacks the default route and pins the server IP to avoid loops).
- **DNS management** via `systemd-resolved`/`resolvectl` or `/etc/resolv.conf`,
  including per-domain DNS in split-tunnel mode.
- **Optional IPv6 blocking** with `ip6tables`.
- **Server NAT and forwarding** (MASQUERADE, forward rules, TCP MSS clamping).
- **Clean teardown**: installed routes, DNS settings, firewall rules, and IPv4
  forwarding are restored on exit/SIGTERM.
- **Hot peer reload**: send `SIGHUP` to a server started with `--peer-config`.
- **No runtime dependencies beyond** `cryptography` and `noiseprotocol`; no config
  files are required for single-peer setups.

---

## Project layout

| Path | Purpose |
| --- | --- |
| `vpn.py` | Entire implementation: CLI, protocol, state machines, routing/DNS/NAT helpers. |
| `tests/test_protocol.py` | 87 unit tests (mock kernel/OS calls; no root required). |
| `peers.json` | Example multi-peer server configuration. |
| `my-project-sha256/` | A snapshot copy of the project (not used at runtime). |

---

## Requirements

- **Linux** with `/dev/net/tun` (kernel TUN support).
- **Python 3.10+** (uses `X | Y` type syntax). Developed and verified on **Python 3.12.3**.
- **Root or `CAP_NET_ADMIN`** — required to create/config TUN devices, change routes,
  firewall rules, DNS, and `net.ipv4.ip_forward`.
- CLI tools used at runtime:
  - `ip` (iproute2) — interface/route configuration.
  - `iptables` — server NAT rules, and `ip6tables` — optional IPv6 blocking.
  - `sysctl` — enabling/disabling IPv4 forwarding.
  - `systemctl`/`resolvectl` — optional, used when `systemd-resolved` is active.
- Python packages (tested versions):
  - `cryptography==51.0.1`
  - `noiseprotocol==0.3.1`
  - Transitive pins in the tested environment: `cffi==2.1.1`, `pycparser==3.12`
  - `pip==24.0` was used to install them.

---

## Installation

For reproducible environments, install the exact versions the project was verified
against:

```bash
git clone <repo-url> vpn && cd vpn
python3 -m venv .venv
source .venv/bin/activate
pip install cryptography==51.0.1 noiseprotocol==0.3.1 cffi==2.1.1 pycparser==3.12
```

Equivalent `requirements.txt`:

```text
cryptography==51.0.1
noiseprotocol==0.3.1
cffi==2.1.1
pycparser==3.12
```

---

## Key generation

`vpn.py` expects X25519 keys in PEM format: each endpoint needs its own **private**
key and the other endpoint's **public** key. There is no built-in generator; with
OpenSSL:

```bash
mkdir -p keys
# Server
openssl genpkey -algorithm X25519 -out keys/server-private.pem
openssl pkey -in keys/server-private.pem -pubout -out keys/server-public.pem
# Client
openssl genpkey -algorithm X25519 -out keys/client-private.pem
openssl pkey -in keys/client-private.pem -pubout -out keys/client-public.pem
chmod 600 keys/*-private.pem
```

Private keys must be unencrypted PEM X25519 keys; public keys must be PEM
SubjectPublicKeyInfo X25519 keys. Files are rejected at startup otherwise.

---

## Quick start

Both endpoints need matching tunnel addressing and policy. Example topology:

- Server physical IP: `192.168.56.101`, client physical IP: `192.168.56.1`
- Tunnel subnet: `10.8.0.0/24`; server `10.8.0.1`, client `10.8.0.2`
- A remote LAN `10.77.0.0/24` sits behind the client

### 1. Static single-peer server

```bash
sudo ./vpn.py --mode server \
  --private-key keys/server-private.pem \
  --peer-public-key keys/client-public.pem \
  --tun-name tun1 \
  --tun-ip 10.8.0.1/24 \
  --allowed-ip 10.8.0.2/32 \
  --allowed-ip 10.77.0.0/24 \
  --route 10.77.0.0/24 \
  --remote-ip 192.168.56.1 \
  --bind-ip 0.0.0.0 --local-port 5555
```

- `--allowed-ip` is the list of inner IPv4 prefixes accepted **from** and **sent to**
  this peer (client tunnel address + any networks behind it).
- `--route` installs kernel routes through the TUN device while the peer's session is
  active (`10.77.0.0/24` above; it must be a subnet of an allowed prefix).
- `--remote-ip` here is the client's expected physical UDP source IP; when set,
  packets/handshakes from other addresses are ignored.

### 2. Split-tunnel client

```bash
sudo ./vpn.py --mode client \
  --private-key keys/client-private.pem \
  --peer-public-key keys/server-public.pem \
  --tun-name tun0 \
  --tun-ip 10.8.0.2/24 \
  --allowed-ip 10.8.0.0/24 \
  --allowed-ip 10.77.0.0/24 \
  --route 10.77.0.0/24 \
  --remote-ip 192.168.56.101 --remote-port 5555
```

- The tunnel's connected route (`10.8.0.0/24` via `tun0`) already covers the tunnel
  subnet; `--route 10.77.0.0/24` additionally sends that LAN through the tunnel.
- Every `--route` must be covered by some `--allowed-ip`.
- `--remote-ip` is the server's physical address. Because it was passed explicitly,
  the client also rejects UDP packets from any other address.

### 3. Multi-peer server with `--peer-config`

```bash
sudo ./vpn.py --mode server \
  --private-key keys/server-private.pem \
  --peer-config peers.json \
  --tun-name tun1 --tun-ip 10.8.0.1/24 \
  --bind-ip 0.0.0.0 --local-port 5555
```

```json
{
  "peers": [
    {
      "public_key": "./keys/client-public.pem",
      "allowed_networks": ["10.8.0.2/32", "10.77.0.0/24"],
      "routes": ["10.77.0.0/24"],
      "remote_ip": "192.168.56.1"
    },
    {
      "public_key": "./keys/client2-public.pem",
      "allowed_networks": ["10.8.0.3/32"]
    }
  ]
}
```

`--peer-config` cannot be combined with `--peer-public-key`, `--allowed-ip`,
`--route`, or `--remote-ip`. Send `SIGHUP` to reload it (see
[How it works](#how-it-works)).

### 4. Dynamic IP leasing

Server (`10.9.0.0/24` becomes the pool; the server itself uses `10.9.0.1`):

```bash
sudo ./vpn.py --mode server \
  --private-key keys/server-private.pem \
  --peer-config peers.json \
  --dynamic-ip --tun-ip 10.9.0.1/24 \
  --lease-file leases.json
```

Client (no `--tun-ip`; address, routes, and DNS are configured after the lease arrives):

```bash
sudo ./vpn.py --mode client \
  --private-key keys/client-private.pem \
  --peer-public-key keys/server-public.pem \
  --dynamic-ip \
  --allowed-ip 0.0.0.0/0 \
  --remote-ip 192.168.56.101
```

- Each peer key receives a stable address; the same key always gets the same lease.
- With `--dynamic-ip` on the server, peers' `allowed_networks` must not overlap the
  pool (they are usually omitted or only list networks behind the client).
- If persisted with `--lease-file`, leases survive restarts. Peers removed during a
  reload lose their leases.

### 5. Full tunnel with NAT and DNS

Server:

```bash
sudo ./vpn.py --mode server \
  --private-key keys/server-private.pem \
  --peer-public-key keys/client-public.pem \
  --tun-name tun1 --tun-ip 10.8.0.1/24 \
  --allowed-ip 0.0.0.0/0 \
  --enable-forwarding --nat-interface eth0
```

Client:

```bash
sudo ./vpn.py --mode client \
  --private-key keys/client-private.pem \
  --peer-public-key keys/server-public.pem \
  --tun-name tun0 --tun-ip 10.8.0.2/24 \
  --allowed-ip 0.0.0.0/0 \
  --full-tunnel \
  --dns 10.8.0.1 \
  --remote-ip 192.168.56.101
```

- Full tunnel requires `--allowed-ip 0.0.0.0/0`, forbids `--route` and
  `--dns-domain`, and automatically blocks non-loopback IPv6.
- The server needs `--enable-forwarding` (and usually `--nat-interface`) to route
  clients out to the internet. NAT requires forwarding.
- The DNS server must be covered by `--allowed-ip` and must not be the peer's
  physical IP. In split-tunnel mode it must also be routed via the tunnel.

---

## CLI reference

`--mode` is required and determines which options are valid. Repeatable flags are
marked "repeatable".

| Option | Modes | Default | Meaning |
| --- | --- | --- | --- |
| `--mode {client,server}` | both | — | Endpoint role (required). |
| `--private-key PATH` | both | — | Local X25519 private key PEM (required). |
| `--peer-public-key PATH` | client (required), server (unless `--peer-config`) | — | Pinned peer X25519 public key PEM. |
| `--peer-config PATH` | server only | — | JSON peer list; exclusive with `--peer-public-key`, `--allowed-ip`, `--route`, `--remote-ip`. |
| `--tun-name NAME` | both | `tun0` (client), `tun1` (server) | TUN interface name; max 15 bytes. |
| `--tun-ip CIDR` | both | — | Local tunnel IPv4 with prefix. Required unless dynamic client; in dynamic mode it defines the pool (must be ≤ `/30` and a usable network host). |
| `--allowed-ip CIDR` | both (repeatable) | `[]` | Inner prefixes allowed for the peer (source and destination). Required for non-dynamic non-peer-config setups. |
| `--route CIDR` | both (repeatable) | `[]` | Destinations routed through the TUN device. Must be a subnet of an allowed prefix, not `0.0.0.0/0`, not overlap the tunnel subnet, and not contain the peer's physical IP. |
| `--remote-ip IPV4` | both | `192.168.56.101` client; `192.168.56.1` server | Client: server physical IP (default above). Server (single-peer): expected client source IP. Also makes the client restrict accepted UDP peers when set. |
| `--local-port PORT` | both | `5555` | Local UDP port. |
| `--remote-port PORT` | both | `5555` | Remote UDP port. |
| `--bind-ip IPV4` | both | `0.0.0.0` | Local UDP bind address. |
| `--dynamic-ip` | both | off | Request/issue a leased tunnel IP. Client must omit `--tun-ip`. |
| `--lease-file PATH` | server only | — | Persist dynamic leases; requires `--dynamic-ip`. |
| `--full-tunnel` | client only | off | Route all IPv4 through the VPN (requires `--allowed-ip 0.0.0.0/0`). Implies IPv6 blocking. |
| `--block-ipv6` | client only | off | Reject outbound IPv6 (except loopback) while running. |
| `--dns IPV4` | client only (repeatable) | `[]` | DNS server(s) used over the VPN. |
| `--dns-domain DOMAIN` | client only (repeatable) | `[]` | Domain suffix routed to the VPN DNS in split-tunnel mode; requires `--dns`, invalid with `--full-tunnel`. |
| `--enable-forwarding` | both | off | Set `net.ipv4.ip_forward=1` if it was `0`; restore on exit. |
| `--nat-interface IFACE` | server only | — | Outgoing interface for MASQUERADE/forwarding rules; requires `--enable-forwarding`, cannot be `tun*`/`lo`. |

Signals: `SIGTERM` (and client `SIGHUP`) shut down cleanly; on the server with
`--peer-config`, `SIGHUP` reloads peers without restarting.

---

## Peer configuration (`peers.json`)

```json
{
  "peers": [
    {
      "public_key": "./keys/client-public.pem",
      "allowed_networks": ["10.8.0.2/32", "10.77.0.0/24"],
      "routes": ["10.77.0.0/24"],
      "remote_ip": "192.168.56.1"
    }
  ]
}
```

| Field | Required | Description |
| --- | --- | --- |
| `public_key` | yes | Path to the peer's X25519 public key PEM. Relative paths resolve against the config file's directory. |
| `allowed_networks` | no* | CIDR strings allowed for the peer in both directions. Required for static peers; must not overlap between peers or (in dynamic mode) overlap the IP pool. |
| `routes` | no | CIDRs installed as kernel routes via the TUN device only while that peer has an active session. Must be subnets of `allowed_networks`, cannot be `0.0.0.0/0`, cannot overlap the tunnel subnet or contain the peer's physical IP. |
| `remote_ip` | no | If present, only UDP packets from this IP are accepted for this peer. Omit or `null` to accept any source. |

Validation rules (enforced at startup and reload):

- Document must be exactly `{"peers": [...]}` with a non-empty list.
- Unknown fields are rejected.
- Public key paths must be unique and load to distinct X25519 keys.
- `allowed_networks` must be pairwise non-overlapping across all peers.

---

## Lease file format

Written atomically (temp file + `fsync` + rename) and validated strictly on load:
exact fields, version `1`, matching network string, 64-char lowercase hex peer keys,
and assignable addresses (not the network, broadcast, or server IP, no duplicates).
Leases for peers no longer in the config are pruned. A missing file means no leases.

```json
{
  "version": 1,
  "network": "10.9.0.0/24",
  "leases": {
    "b6f1...64 hex chars...9a": "10.9.0.2",
    "0c44...64 hex chars...71": "10.9.0.3"
  }
}
```

---

## How it works

### Data path

1. A packet written to the TUN device is read (up to 16 per wakeup).
2. Its IPv4 destination is checked against the session's allowed destinations; on the
   server, the active session that owns the longest matching prefix is chosen.
3. The packet is sealed and sent as a UDP datagram to the peer's current endpoint.
4. Inbound UDP datagrams are demultiplexed by message type and session index,
   decrypted, source-checked against the session's allowed sources, and written to TUN.
5. Zero-length encrypted transport packets are keepalives; the server echoes them.

TUN MTU is fixed at **1420** on both sides. UDP receive buffer is 4096 bytes, TUN
reads are 2048 bytes.

### Handshake

```
Client                                          Server
  │  MSG_HANDSHAKE_INIT (Noise IK msg 1)           │
  │  payload: client_index(4) | timestamp_ns(8)    │
  ├───────────────────────────────────────────────▶│
  │                                                │ verifies pinned client key,
  │                                                │ timestamp > last seen for peer
  │  MSG_HANDSHAKE_REPLY (msg 2)                    │ (or MSG_HANDSHAKE_LEASE_REPLY)
  │  payload: server_index(4)  [| addr(4) | prefix(1)]
  │◀───────────────────────────────────────────────┤
  │  client installs session, sends empty transport │
  ├───────────────────────────────────────────────▶│ first valid transport packet
  │                                                │ activates pending session
```

- The server tries each configured peer (that matches the source-address restriction)
  until Noise authenticates one; the static key is compared to the pinned key.
- Handshake `timestamp` (client nanoseconds, forced strictly increasing) rejects
  replays. A retransmitted **exact** init from the same endpoint within 15 s gets the
  cached reply without consuming a new timestamp.
- Dynamic mode: the server allocates/reuses a lease, includes it in the reply
  (`!I4sB`: index, IPv4, prefix), and adds the lease `/32` to the session's allowed
  prefixes. The client configures its TUN address only after a valid lease reply.
- The client initiates all handshakes, including rekeys.

### Transport encryption

- Cipher: ChaCha20-Poly1305 with per-direction keys from the completed Noise handshake.
- Nonce: `00000000 || counter` (8-byte little-endian counter).
- Associated data: the 13-byte transport header (`!BIQ`: type, receiver index, counter).
- Counter starts at 0 per session and must stay below `REJECT_AFTER_PACKETS`.
- **Replay window**: 64 counters; out-of-order packets inside the window are accepted,
  duplicates and packets older than the window are rejected. The window advances only
  after successful AEAD authentication.
- **Endpoint roaming**: a session's remote UDP address changes only when a valid packet
  arrives with a counter higher than any previously seen for that session.

### Sessions and timers

- Each session is `PENDING` (handshake replied), `ACTIVE`, or `RETIRING`.
- A new session for a peer replaces any pending one and retires the previous active
  one. Retiring sessions can still decrypt in-flight packets but are never selected for
  outbound traffic, and are discarded on expiry.
- Rekey is triggered at 120 s or 2²⁰ packets; hard expiry at 180 s or 2²¹ packets.
- The client sends a keepalive every 10 s while active, retries handshakes every 2 s
  for up to 15 s, and starts a fresh handshake after 30 s without received traffic.
- In dynamic mode the server drops a peer's active session after 60 s without valid
  received transport. A dynamic client deletes its TUN address when no session exists
  and re-handshakes.

### Routing, DNS, and policy

- **Allowed prefixes** gate both directions: server and client reject decrypted packets
  whose source is outside `allowed_sources` and do not encrypt packets whose
  destination is outside `allowed_destinations` (currently both use the configured
  allowed list, plus the lease in dynamic mode).
- **Kernel routes on the server** are the union of `routes` from *active* sessions only;
  routes are added/removed dynamically each event-loop iteration.
- **Full tunnel**: adds `0.0.0.0/1` and `128.0.0.0/1` via TUN, and a host route
  (`/32`) for the server's physical IP via the original gateway so the UDP tunnel
  itself does not loop into the tunnel.
- **DNS** (`--dns`, `--dns-domain`):
  - If `systemd-resolved` is active, uses `resolvectl dns/domain/default-route` on the
    TUN device. Full tunnel (or no domains) routes all queries with `~.`; otherwise
    only the listed `~domain` suffixes are routed.
  - Otherwise requires `/etc/resolv.conf` to be a regular file and writes only
    `nameserver` lines (per-domain DNS is rejected). Original contents and mode are
    restored on exit.
  - DNS addresses must be unicast, covered by `--allowed-ip`, not the peer's physical
    IP, and in split-tunnel static mode must be routed via the tunnel.
- **IPv6**: `--full-tunnel` (always) or `--block-ipv6` installs
  `ip6tables -t filter -I OUTPUT ! -o lo -j REJECT`. Note this rule is global, not
  scoped to the TUN interface.
- **Server NAT** (`--nat-interface`): inserts iptables rules tagged with
  `--comment vpn.py-<pid>`:
  - `filter FORWARD`: accept `tun → iface` from the tunnel subnet.
  - `filter FORWARD`: accept `iface → tun` to the tunnel subnet for
    `ESTABLISHED,RELATED` conntrack states.
  - `nat POSTROUTING`: MASQUERADE tunnel-subnet traffic leaving `iface`.
  - `mangle FORWARD`: TCP MSS clamp to PMTU for `SYN` packets.
- **IPv4 forwarding**: enabling sets `/proc/sys/net/ipv4/ip_forward` to `1` only if it
  was `0`; on exit it is set back to `0` only if this process changed it.
- **Teardown**: routes, DNS state, installed firewall rules, TUN fd, sockets, and
  forwarding are cleaned up on normal exit, `SIGTERM`, or `SIGINT`.

### Peer reload (`SIGHUP`, server with `--peer-config`)

1. Re-read and validate the peer file and load public keys.
2. If leases must be removed and saving the lease file fails, the reload is aborted and
   in-memory state is left untouched.
3. On success: removed peers lose their sessions and leases; new/updated peers take
   effect immediately; existing unchanged peers and their sessions are preserved.
4. Errors are printed and the old configuration stays active.

---

## Wire protocol

All multi-byte integers are big-endian. UDP payload starts with a 1-byte message type.

| Type | Name | Body length | Contents |
| --- | --- | --- | --- |
| `1` | `MSG_HANDSHAKE_INIT` | 108 | Noise IK message 1; encrypted payload `!IQ` = client index (4), timestamp ns (8). |
| `2` | `MSG_HANDSHAKE_REPLY` | 52 | Noise IK message 2; encrypted payload = server index (4). |
| `3` | `MSG_HANDSHAKE_LEASE_REPLY` | 57 | Noise IK message 2; encrypted payload `!I4sB` = server index (4), IPv4 (4), prefix length (1). |
| `4` | `MSG_TRANSPORT` | 13 + len(pt) + 16 | Header `!BIQ` = type, receiver index, 64-bit counter; then AEAD ciphertext + 16-byte tag. |

- Nonce for transport: `b"\x00" * 4 + counter.to_bytes(8, "little")`.
- AAD for transport: the 13-byte header.
- Session index 0 and any 32-bit value are possible locally; uniqueness is checked
  against current sessions. Indexes are chosen by the receiver of a message: the client
  picks the index the server uses when sending to it, and vice versa.
- Any unknown type, wrong length, wrong receiver index, failed authentication, replayed
  counter, or disallowed inner source/destination silently drops the datagram.

---

## Timers and constants

| Constant | Value | Meaning |
| --- | --- | --- |
| Default UDP ports | `5555` local and remote | |
| TUN MTU | `1420` | Set on both client and server |
| `REPLAY_WINDOW_SIZE` | `64` | Transport replay window in packets |
| `HANDSHAKE_RETRY_INTERVAL` | `2 s` | Client handshake/activation retry |
| `HANDSHAKE_TIMEOUT` | `15 s` | Pending handshake lifetime (both sides) |
| `KEEPALIVE_INTERVAL` | `10 s` | Client keepalive period |
| `PEER_DEAD_TIMEOUT` | `30 s` | Client rehandshakes after this much silence |
| `LEASE_IDLE_TIMEOUT` | `60 s` | Dynamic server drops idle active sessions |
| `REKEY_AFTER_TIME` | `120 s` | Client starts rekey |
| `REJECT_AFTER_TIME` | `180 s` | Session hard expiry |
| `REKEY_AFTER_PACKETS` | `2²⁰` | Client starts rekey |
| `REJECT_AFTER_PACKETS` | `2²¹` | Session hard expiry / max counter |
| `IO_BATCH_LIMIT` | `16` | TUN packets read per event-loop pass |
| `LEASE_FILE_VERSION` | `1` | Lease JSON schema version |

---

## Running the tests

From the repository root (the tests `import vpn` from there), using the pinned
environment described in [Installation](#installation):

```bash
source .venv/bin/activate
python --version   # Python 3.12.3 in the verified environment
pip list           # cryptography 51.0.1, noiseprotocol 0.3.1, cffi 2.1.1, pycparser 3.12
python -m unittest discover -s tests -v
# or: python -m unittest tests.test_protocol -v
```

The 87 tests pass in this pinned environment. They cover peer config
parsing/validation, reload behavior and lease persistence, replay window and transport
AEAD, handshake flows, session thresholds and state transitions, policy checks, route
synchronization, DNS/lease helpers, and firewall rule setup/cleanup. All kernel and OS
interactions are mocked; running tests does not require root or a TUN device.

---

## Security notes and limitations

- **No key management**: keys are generated externally; there is no rotation tooling,
  revocation list, or encrypted key storage.
- **Server drives nothing**: servers never initiate handshakes or keepalives, so the
  server cannot force a client to rekey early; sessions simply expire after 180 s if a
  client stops rekeying.
- **One active session per peer**; a fresh handshake retires the old session (kept only
  for decrypting in-flight packets).
- **IPv4 only inside the tunnel.** IPv6 is either blocked (globally) or left untouched.
- **Not crash-safe for kernel state**: `SIGKILL`, power loss, or a crash can leave
  behind routes, iptables rules (tagged `vpn.py-<pid>`), DNS changes, or
  `ip_forward=1`. Cleanup happens only on normal exit/`SIGTERM`/`SIGINT`.
- **iptables backend**: NAT rules use the `iptables`/`ip6tables` commands with `-w`;
  systems with nftables-only tooling need the `iptables-nft` compatibility layer.
- **Root required** for all interface/route/firewall/DNS operations. Run with the
  minimum capabilities you can (`CAP_NET_ADMIN` plus file access to keys and
  `/proc/sys/net/ipv4/ip_forward`), and keep private keys `0600`.
- **DNS without systemd-resolved** overwrites `/etc/resolv.conf` and refuses symlinks,
  non-regular files, and per-domain configs.
- **No formal audit or fuzzing**; protocol code is intentionally compact and readable
  but should be reviewed before production use.
