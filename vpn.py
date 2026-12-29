from email import parser
from dataclasses import dataclass, field
import errno
import shutil
import signal
from enum import Enum, auto
import tempfile
from time import monotonic, time_ns
from ipaddress import IPv4Address, IPv4Network, IPv4Interface
from secrets import randbits
from noise.exceptions import NoiseValueError
from pathlib import Path
from noise.connection import Keypair, NoiseConnection
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
import subprocess
import json
import os, struct, fcntl,socket, select, argparse
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

TUNSETIFF = 0x400454CA
IFF_TUN   = 0x0001
IFF_NO_PI = 0x1000

SIOCSIFMTU = 0x8922

LOCALPORT = 5555
REMOTEPORT = 5555

MSG_HANDSHAKE_INIT = 1
MSG_HANDSHAKE_REPLY = 2
MSG_HANDSHAKE_LEASE_REPLY = 3
MSG_TRANSPORT = 4
LEASE_REPLY_PAYLOAD = struct.Struct("!I4sB")
SESSION_INDEX = struct.Struct("!I")
HANDSHAKE_INIT_PAYLOAD = struct.Struct("!IQ")

HANDSHAKE_BODY_LENGTHS = {
    MSG_HANDSHAKE_INIT: 108,
    MSG_HANDSHAKE_REPLY: 52,
    MSG_HANDSHAKE_LEASE_REPLY : 57,
}


TRANSPORT_HEADER = struct.Struct("!BIQ")
AEAD_TAG_SIZE = 16
RESERVED_COUNTER = (1 << 64) - 1

HANDSHAKE_RETRY_INTERVAL = 2.0
HANDSHAKE_TIMEOUT = 15.0
REPLAY_WINDOW_SIZE = 64
REPLAY_WINDOW_MASK = (1 << REPLAY_WINDOW_SIZE) - 1
KEEPALIVE_INTERVAL = 10.0
PEER_DEAD_TIMEOUT = 30.0
LEASE_IDLE_TIMEOUT = 60.0
REKEY_AFTER_TIME = 120.0
REJECT_AFTER_TIME = 180.0
REKEY_AFTER_PACKETS = 1 << 20
REJECT_AFTER_PACKETS = 1 << 21
IO_BATCH_LIMIT = 16
LEASE_FILE_VERSION = 1

# Dynamuc leasing for server to auto assign IP address to the client after authenticating.
class IPPool:
    def __init__(self, network, server_ip):
        if (network.prefixlen > 30 or server_ip not in network or server_ip in (network.network_address,network.broadcast_address)):
            raise ValueError("Invalid IP pool configuration")

        self.network = network
        self.server_ip = server_ip
        self.leases = {}

    def allocate(self, peer_key):
        if peer_key in self.leases:
            return self.leases[peer_key] # if ip was already allocated, return the assigned ip.

        used_ips = set(self.leases.values())

        for address in self.network.hosts():
            if address != self.server_ip and address not in used_ips:
                self.leases[peer_key] = address
                return address

        raise ValueError("IP pool exhausted")

    def export_leases(self):
        return dict(self.leases)
    
    def release(self, peer_key):
        return self.leases.pop(peer_key, None)

    def restore_leases(self, leases):
        restored = {}
        used_addresses = set()

        for peer_key, address in leases.items():
            if not isinstance(peer_key, bytes) or len(peer_key) != 32:
                raise ValueError("Lease peer key must be exactly 32 bytes")

            if not isinstance(address, IPv4Address):
                raise ValueError("Lease address must be an IPv4Address")

            if (
                address not in self.network
                or address in (
                    self.network.network_address,
                    self.network.broadcast_address,
                    self.server_ip,
                )
            ):
                raise ValueError(
                    f"Lease address {address} is not assignable from {self.network}"
                )

            if address in used_addresses:
                raise ValueError(f"Duplicate lease address {address}")

            used_addresses.add(address)
            restored[peer_key] = address

        self.leases = restored

def encode_lease_document(network, leases):
    return {
        "version": LEASE_FILE_VERSION,
        "network": str(network),
        "leases": {
            peer_key.hex(): str(address)
            for peer_key, address in sorted(leases.items())
        },
    }

def decode_lease_document(document, network, allowed_peer_keys=None):
    expected_fields = {"version", "network", "leases"}
    if not isinstance(document, dict) or set(document) != expected_fields:
        raise ValueError(
            "Lease file must contain exactly version, network, and leases"
        )

    if document["version"] != LEASE_FILE_VERSION:
        raise ValueError(
            f"Unsupported lease file version: {document['version']!r}"
        )

    if document["network"] != str(network):
        raise ValueError(
            f"Lease file network {document['network']!r} does not match {network}"
        )

    raw_leases = document["leases"]
    if not isinstance(raw_leases, dict):
        raise ValueError("Lease file leases must be an object")
    
    leases = {}
    for raw_peer_key, raw_address in raw_leases.items():
        if not isinstance(raw_peer_key, str):
            raise ValueError("Lease peer keys must be hex strings")

        try:
            peer_key = bytes.fromhex(raw_peer_key)
        except ValueError as exc:
            raise ValueError(
                f"Invalid lease peer key {raw_peer_key!r}"
            ) from exc

        if len(peer_key) != 32 or peer_key.hex() != raw_peer_key:
            raise ValueError(
                "Lease peer key must be 64 lowercase hex characters: "
                f"{raw_peer_key!r}"
            )

        if not isinstance(raw_address, str):
            raise ValueError(
                f"Lease address for {raw_peer_key} must be a string"
            )

        try:
            address = IPv4Address(raw_address)
        except ValueError as exc:
            raise ValueError(
                f"Invalid lease address {raw_address!r} for {raw_peer_key}"
            ) from exc

        if allowed_peer_keys is not None and peer_key not in allowed_peer_keys:
            continue

        leases[peer_key] = address

    return leases

def load_lease_file(path, network, allowed_peer_keys=None):
    try:
        document = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"Cannot read lease file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in lease file {path}: {exc}"
        ) from exc

    return decode_lease_document(
        document,
        network,
        allowed_peer_keys=allowed_peer_keys,
    )

def save_lease_file(path, network, leases):
    document = encode_lease_document(network, leases)
    content = json.dumps(document, indent=2, sort_keys=True) + "\n"

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)

    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass
        raise

# Replay window to prevent replay attacks by tracking the highest received counter and a bitmask of seen counters within the window
class ReplayWindow:
    def __init__(self):
        self.highest = -1
        self.seen = 0

    def can_accept(self, counter):
        if counter > self.highest:
            return True

        distance = self.highest - counter
        if distance >= REPLAY_WINDOW_SIZE:
            return False
        return (self.seen & (1 << distance)) == 0

    def mark_received(self, counter):
        if counter > self.highest:
            shift = min(counter - self.highest, REPLAY_WINDOW_SIZE)
            self.seen = ((self.seen << shift) | 1) & REPLAY_WINDOW_MASK
            self.highest = counter
        else:
            self.seen |= 1 << (self.highest - counter)

class SessionExpired(ValueError):
    pass
# A transport session represents a secure communication channel established after the Noise handshake has completed. It uses AEAD (Authenticated Encryption with Associated Data) to encrypt and decrypt packets sent over the channel.
class TransportSession:
    def __init__(self, handshake, local_index, peer_index):
        if not handshake.handshake_finished:
            raise ValueError("Noise handshake has not completed")

        noise = handshake.noise_protocol
        self.created_at = monotonic()
        self.send_aead = ChaCha20Poly1305(noise.cipher_state_encrypt.k)
        self.recv_aead = ChaCha20Poly1305(noise.cipher_state_decrypt.k)
        self.local_index = local_index
        self.peer_index = peer_index
        self.send_counter = 0
        self.recv_window = ReplayWindow()

    def seal(self, packet):
        if self.is_expired(monotonic()):
            raise SessionExpired("Transport session expired")
        datagram = seal_transport(
            self.send_aead, self.peer_index, self.send_counter, packet
        )
        self.send_counter += 1
        return datagram

    def open(self, datagram):
        if self.is_expired(monotonic()):
                raise SessionExpired("Transport session expired")
        _, counter, packet = open_transport(
            self.recv_aead,
            datagram,
            expected_index=self.local_index,
            replay_window=self.recv_window,
        )
        return counter, packet
    def needs_rekey(self, now):
        return (
            now - self.created_at >= REKEY_AFTER_TIME
            or self.send_counter >= REKEY_AFTER_PACKETS
            or self.recv_window.highest + 1 >= REKEY_AFTER_PACKETS
        )
    def is_expired(self, now):
        return (now - self.created_at >= REJECT_AFTER_TIME
                or self.send_counter >= REJECT_AFTER_PACKETS
                or self.recv_window.highest + 1 >= REJECT_AFTER_PACKETS# Check if the highest received counter plus one exceeds the rekey threshold
                )

class SessionState(Enum):
    PENDING = auto()
    ACTIVE = auto()
    RETIRING = auto()


@dataclass
class SessionEntry:
    transport: TransportSession
    allowed_sources: tuple[IPv4Network, ...]
    allowed_destinations: tuple[IPv4Network, ...]
    kernel_routes: tuple[IPv4Network, ...] = ()
    state: SessionState = SessionState.PENDING

    def activate(self):
        if self.state is not SessionState.PENDING:
            raise ValueError("Only a pending session can be activated")
        self.state = SessionState.ACTIVE

    def retire(self):
        if self.state is not SessionState.ACTIVE:
            raise ValueError("Only an active session can be retired")
        self.state = SessionState.RETIRING

    @property
    def local_index(self):
        return self.transport.local_index

    @property
    def created_at(self):
        return self.transport.created_at

    def seal(self, packet):
        return self.transport.seal(packet)

    def open(self, datagram):
        return self.transport.open(datagram)

    def is_expired(self, now):
        return self.transport.is_expired(now)

    def needs_rekey(self, now):
        return self.transport.needs_rekey(now)

@dataclass
class SessionEndpoint:
    address: tuple[str, int] | None = None
    last_counter: int = -1

    def observe(self, address, counter):
        if counter > self.last_counter:
            self.address = address
            self.last_counter = counter

@dataclass
class PendingHandshake:
    session: SessionEntry
    init_body: bytes
    reply_datagram: bytes
    reply_endpoint: tuple[str, int]
    deadline: float

    def matches(self, init_body):
        return init_body == self.init_body

    def cached_reply_for(self, reply_endpoint):
        if reply_endpoint != self.reply_endpoint:
            return None
        return self.reply_datagram

    def is_expired(self, now):
        return now >= self.deadline

@dataclass
class PeerState:
    last_client_timestamp: int = -1
    pending: PendingHandshake | None = None
    active: SessionEntry | None = None
    last_rx: float | None = None

@dataclass
class ServerState:
    sessions: dict[int, SessionEntry] = field(default_factory=dict)
    endpoints: dict[int, SessionEndpoint] = field(default_factory=dict)
    peers: dict[bytes, PeerState] = field(default_factory=dict)
    session_owners: dict[int, bytes] = field(default_factory=dict)

    def peer_for(self, peer_key):
        peer = self.peers.get(peer_key)
        if peer is None:
            peer = PeerState()
            self.peers[peer_key] = peer
        return peer
    
    def pending_for(self, peer_key):
        peer = self.peers.get(peer_key)
        if peer is None:
            return None
        return peer.pending

    def has_pending_for(self, peer_key):
        return self.pending_for(peer_key) is not None

    def active_for(self, peer_key):
        peer = self.peers.get(peer_key)
        if peer is None:
            return None
        return peer.active

    def last_rx_for(self, peer_key):
        peer = self.peers.get(peer_key)
        if peer is None:
            return None
        return peer.last_rx

    def active_sessions(self):
        return [
            (peer_key, peer.active)
            for peer_key, peer in self.peers.items()
            if peer.active is not None
        ]

    def has_active_sessions(self):
        return any(
            peer.active is not None
            for peer in self.peers.values()
        )

    def active_kernel_routes(self):
        routes = []
        seen = set()
        for _, session in self.active_sessions():
            for network in session.kernel_routes:
                if network in seen:
                    continue
                seen.add(network)
                routes.append(network)
        return tuple(routes)

    def active_session_for_destination(self, destination):
        best_prefix = -1
        best_peers = set()
        best_session = None

        for peer_key, session in self.active_sessions():
            for network in session.allowed_destinations:
                if destination not in network:
                    continue

                if network.prefixlen > best_prefix:
                    best_prefix = network.prefixlen
                    best_peers = {peer_key}
                    best_session = session
                elif network.prefixlen == best_prefix:
                    best_peers.add(peer_key)

        if len(best_peers) != 1:
            return None
        return best_session

    def lookup_session(self, local_index):
        return self.sessions.get(local_index)

    def endpoint_for(self, session):
        return self.endpoints[session.local_index]
    
    def _remove_session(self, session):
        index = session.local_index
        self.sessions.pop(index, None)
        self.endpoints.pop(index, None)
        peer_key = self.session_owners.pop(index, None)
        if peer_key is None:
            return

        peer = self.peers.get(peer_key)
        if peer is None:
            return

        if peer.pending is not None and peer.pending.session is session:
            peer.pending = None
        if peer.active is session:
            peer.active = None
            peer.last_rx = None

    def _check_pending_index(self, session, previous_pending):
        index = session.local_index
        previous_index = (
            previous_pending.session.local_index
            if previous_pending is not None
            else None
        )
        if index in self.sessions and index != previous_index:
            raise ValueError("Session index is already in use")

    def add_pending(self, peer_key, pending):
        session = pending.session
        if session.state is not SessionState.PENDING:
            raise ValueError("Only a pending session can be added")

        peer = self.peer_for(peer_key)
        self._check_pending_index(session, peer.pending)

        if peer.pending is not None:
            self._remove_session(peer.pending.session)

        self.sessions[session.local_index] = session
        self.session_owners[session.local_index] = peer_key
        peer.pending = pending

    def activate_pending(self, session, endpoint, counter):
        peer_key = self.session_owners.get(session.local_index)
        if peer_key is None:
            raise ValueError("Session is not pending")

        peer = self.peers[peer_key]
        if peer.pending is None or peer.pending.session is not session:
            raise ValueError("Session is not pending")

        old_active = peer.active
        if old_active is not None:
            old_active.retire()

        session.activate()
        peer.pending = None
        peer.active = session
        peer.last_rx = None

        session_endpoint = SessionEndpoint()
        session_endpoint.observe(endpoint, counter)
        self.endpoints[session.local_index] = session_endpoint

    def observe_endpoint(self, session, endpoint, counter):
        self.endpoints[session.local_index].observe(endpoint, counter)

    def discard_expired_pending(self, now):
        discarded = False
        for peer in self.peers.values():
            pending = peer.pending
            if pending is None or not pending.is_expired(now):
                continue

            self._remove_session(pending.session)
            peer.pending = None
            discarded = True
        return discarded
    
    def clear_active_sessions(self, peer_key):
        peer = self.peers.get(peer_key)
        if peer is None:
            return

        for session in list(self.sessions.values()):
            if self.session_owners.get(session.local_index) != peer_key:
                continue
            if session.state in (SessionState.ACTIVE, SessionState.RETIRING):
                self._remove_session(session)

        peer.active = None
        peer.last_rx = None

    def discard_sessions_for_peers(self, peer_keys):
        removed_peers = set(peer_keys)
        if not removed_peers:
            return

        for session in list(self.sessions.values()):
            owner = self.session_owners.get(session.local_index)
            if owner in removed_peers:
                self._remove_session(session)

        for peer_key in removed_peers:
            peer = self.peers.get(peer_key)
            if peer is None:
                continue
            peer.pending = None
            peer.active = None
            peer.last_rx = None

    def discard_expired_sessions(self, now):
        discarded = False
        for session in list(self.sessions.values()):
            if session.state is SessionState.PENDING:
                continue
            if not session.is_expired(now):
                continue

            self._remove_session(session)
            discarded = True
        return discarded

    def mark_rx_for_session(self, session, now):
        peer_key = self.session_owners.get(session.local_index)
        if peer_key is None:
            raise ValueError("Session does not belong to a peer")
        self.peers[peer_key].last_rx = now

    def pending_by_init(self, init_body):
        for peer in self.peers.values():
            pending = peer.pending
            if pending is not None and pending.matches(init_body):
                return pending
        return None

    def pending_for_session(self, session):
        for peer in self.peers.values():
            pending = peer.pending
            if pending is not None and pending.session is session:
                return pending
        return None

    def pending_deadlines(self):
        return [peer.pending.deadline
            for peer in self.peers.values()
            if peer.pending is not None]

    def session_deadlines(self):
        return [session.created_at + REJECT_AFTER_TIME
            for session in self.sessions.values()
            if session.state is not SessionState.PENDING]

def decode_session_index(payload):
    if len(payload) != SESSION_INDEX.size:
        raise ValueError("Expected a four-byte session index")
    return SESSION_INDEX.unpack(payload)[0]

def decode_lease_reply(payload):
    if len(payload) != LEASE_REPLY_PAYLOAD.size:
        raise ValueError("Invalid lease reply payload")

    session_index, address, prefix = LEASE_REPLY_PAYLOAD.unpack(payload)

    interface = IPv4Interface(f"{IPv4Address(address)}/{prefix}")

    if (prefix > 30 or interface.ip in (interface.network.network_address,interface.network.broadcast_address)):
        raise ValueError("Invalid leased IPv4 address")

    return session_index, interface

# Encrypt and pack a transport datagram with the given AEAD, receiver index, counter, and packet
def seal_transport(aead, receiver_index, counter, packet):
    if not 0 <= counter < REJECT_AFTER_PACKETS:
        raise ValueError("Transport counter out of range")

    header = TRANSPORT_HEADER.pack(MSG_TRANSPORT, receiver_index, counter)
    nonce = b"\x00" * 4 + counter.to_bytes(8, "little")
    return header + aead.encrypt(nonce, packet, header)


# Unpack and decrypt a transport datagram, returning the receiver index, counter, and decrypted packet
def open_transport(aead, datagram, *, expected_index=None, replay_window=None):
    if len(datagram) < TRANSPORT_HEADER.size + AEAD_TAG_SIZE:
        raise ValueError("Transport datagram is too short")

    header = datagram[:TRANSPORT_HEADER.size]
    message_type, receiver_index, counter = TRANSPORT_HEADER.unpack(header)
    if message_type != MSG_TRANSPORT or counter >= REJECT_AFTER_PACKETS:
        raise ValueError("Invalid transport header")
    # Check if the datagram is addressed to the expected session index and if the counter is within the replay window
    if expected_index is not None and receiver_index != expected_index:
        raise ValueError("Datagram is addressed to a different session")
    if replay_window is not None and not replay_window.can_accept(counter):
        raise ValueError("Duplicate or stale transport counter")
    nonce = b"\x00" * 4 + counter.to_bytes(8, "little")
    packet = aead.decrypt(nonce, datagram[TRANSPORT_HEADER.size:], header)
    if replay_window is not None:
        replay_window.mark_received(counter)
    return receiver_index, counter, packet

# Create a TUN interface with the specified name and return its file descriptor
def create_tun(name):
    tun_fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(tun_fd, TUNSETIFF, ifr)
    return tun_fd

# Set the MTU for the specified network interface
def set_mtu(dev_name, mtu):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ifr = struct.pack("16si", dev_name.encode("utf-8"), mtu)
    fcntl.ioctl(s, SIOCSIFMTU, ifr)
    s.close()

# Configure the TUN interface with the specified name and IP address
def configure_tun(name, address):
    subprocess.run(
        ["ip", "addr", "add", str(address), "dev", name],
        check=True
    )

    subprocess.run(
        ["ip", "link", "set", "dev", name, "up"],
        check=True
    )

# Add routes for the specified networks through the TUN interface and keep track of installed routes
def add_tunnel_routes(name, routes, installed_routes):
    for network in routes:
        subprocess.run(
            ["ip", "route", "add", str(network), "dev", name],
            check=True 
        )
        installed_routes.append(network)

def sync_tunnel_routes(name, desired_routes, installed_routes):
    desired_routes = tuple(desired_routes)
    desired = set(desired_routes)

    for network in list(reversed(installed_routes)):
        if network in desired:
            continue
        subprocess.run(
            ["ip", "route", "del", str(network), "dev", name],
            check=False,
        )
        installed_routes.remove(network)

    installed = set(installed_routes)
    for network in desired_routes:
        if network in installed:
            continue
        subprocess.run(
            ["ip", "route", "add", str(network), "dev", name],
            check=True,
        )
        installed_routes.append(network)
        installed.add(network)

# Remove routes for the specified networks through the TUN interface in reverse order of installation
def remove_tunnel_routes(name, installed_routes):
    for network in reversed(installed_routes):
        subprocess.run(
            ["ip", "route", "del", str(network), "dev", name],
            check=False
        )

# Add a route for the specified remote IP through the TUN interface if it is not already routed through the tunnel. If the route already exists, raise a RuntimeError. If the route is successfully added, return the route arguments used to add it.
def add_peer_route(remote_ip, tun_name):
    result = subprocess.run(
        ["ip", "-j", "-4", "route", "get", remote_ip],
        capture_output=True,
        text=True,
        check=True
    )

    route = json.loads(result.stdout)[0]

    if route["dev"] == tun_name:
        raise RuntimeError("Peer is already routed through the tunnel.")

    host_route = f"{remote_ip}/32"
    route_args = [host_route]

    if "gateway" in route:
        route_args.extend(["via", route["gateway"]])

    route_args.extend(["dev", route["dev"]])

    existing = subprocess.run(
        ["ip", "-4", "route", "show", "exact", host_route],
        capture_output=True,
        text=True,
        check=True
    )

    if existing.stdout.strip():
        return None

    subprocess.run(
        ["ip", "-4", "route", "add", *route_args],
        check=True
    )

    return route_args


# Enable or disable IPv4 forwarding in the kernel by writing to the sysctl interface
def set_ipv4_forwarding(enabled):
    subprocess.run(
        ["sysctl", "-w", f"net.ipv4.ip_forward={int(enabled)}"],
        check=True
    )

# Helper function to monitor and manage firewall rules using iptables or nftables. It adds a rule to the specified table and chain, and keeps track of installed rules for cleanup on exit.
def add_firewall_rule(binary, table, chain, rule, installed_rules):
    rule = [
        "-m", "comment",
        "--comment", f"vpn.py-{os.getpid()}",
        *rule
    ]

    subprocess.run(
        [binary, "-w", "-t", table, "-I", chain, *rule],
        check=True
    )

    installed_rules.append((binary, table, chain, rule))

# Helper function to remove firewall rules that were previously added using add_firewall_rule. It iterates through the list of installed rules in reverse order and removes each rule from the specified table and chain.
def remove_firewall_rules(installed_rules):
    for binary, table, chain, rule in reversed(installed_rules):
        subprocess.run([binary, "-w", "-t", table, "-D", chain, *rule],check=False)

#systemd-resolved is a system service that provides network name resolution to local applications.
def systemd_resolved_active():
    """Return True if systemd-resolved is actively running."""
    if shutil.which("systemctl") is None or shutil.which("resolvectl") is None:
        return False
    result = subprocess.run(["systemctl", "--quiet", "is-active", "systemd-resolved"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False,)
    return result.returncode == 0

def validate_dns_server_address(ip, remote_ip, allowed_networks):
    if (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved):
        raise ValueError(f"DNS server {ip} must be a unicast IPv4 address.")
    if ip == IPv4Address(remote_ip):
        raise ValueError("DNS server must not be the VPN peer's physical IP.")
    if not any(ip in network for network in allowed_networks):
        raise ValueError(f"DNS server {ip} must be covered by --allowed-ip.")

def verify_dns_through_tun(tun_name, dns_servers):
    for dns_ip in dns_servers:
        result = subprocess.run(["ip", "-j", "-4", "route", "get", str(dns_ip)],
            capture_output=True,
            text=True,
            check=True,)
        routes = json.loads(result.stdout)
        if not routes or routes[0].get("dev") != tun_name:
            actual = routes[0].get("dev", "unknown") if routes else "no route"
            raise RuntimeError(
                f"DNS server {dns_ip} would be routed via {actual}, not {tun_name}."
            )

def apply_resolvectl_dns(tun_name, dns_servers, dns_domains, *, full_tunnel):
    server_strs = [str(ip) for ip in dns_servers]
    subprocess.run(["resolvectl", "dns", tun_name, *server_strs], check=True)

    if full_tunnel or not dns_domains:
        subprocess.run(["resolvectl", "domain", tun_name, "~."], check=True)
        subprocess.run(
            ["resolvectl", "default-route", tun_name, "true"],
            check=True,
        )
    else:
        routing_domains = [f"~{domain}" for domain in dns_domains]
        subprocess.run(
            ["resolvectl", "domain", tun_name, *routing_domains],
            check=True,
        )
        subprocess.run(
            ["resolvectl", "default-route", tun_name, "false"],
            check=True,
        )

def write_resolv_conf(path, content, mode):
    fd, tmp_name = tempfile.mkstemp(prefix=".resolv.conf.vpn.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass
        raise

def configure_dns(tun_name, dns_servers, dns_domains, *, full_tunnel):
    if not dns_servers:
        return None

    verify_dns_through_tun(tun_name, dns_servers)

    if systemd_resolved_active():
        try:
            apply_resolvectl_dns(tun_name, dns_servers, dns_domains, full_tunnel=full_tunnel)
        except BaseException:
            subprocess.run(["resolvectl", "revert", tun_name], check=False)
            raise
        return ("resolvectl", tun_name)

    resolv_path = Path("/etc/resolv.conf")
    if resolv_path.is_symlink() or (resolv_path.exists() and not resolv_path.is_file()):
        raise RuntimeError(
            "systemd-resolved is unavailable and /etc/resolv.conf is not a regular "
            "file; refusing to overwrite it."
        )
    if dns_domains:
        raise RuntimeError(
            "systemd-resolved is unavailable; per-domain DNS cannot be configured "
            "through /etc/resolv.conf."
        )

    if resolv_path.exists():
        original_mode = resolv_path.stat().st_mode & 0o777
        original_content = resolv_path.read_bytes()
    else:
        original_mode = 0o644
        original_content = None

    new_content = "".join(
        f"nameserver {ip}\n" for ip in dns_servers
    ).encode("utf-8")

    try:
        write_resolv_conf(resolv_path, new_content, original_mode)
    except BaseException:
        if original_content is None:
            try:
                resolv_path.unlink()
            except FileNotFoundError:
                pass
        else:
            write_resolv_conf(resolv_path, original_content, original_mode)
        raise

    return (
        "resolv.conf",
        {
            "path": str(resolv_path),
            "content": original_content,
            "mode": original_mode,
        },
    )


def restore_dns(dns_state):
    if dns_state is None:
        return

    backend, payload = dns_state

    if backend == "resolvectl":
        result = subprocess.run(["resolvectl", "revert", payload], check=False)
        if result.returncode != 0:
            print(f"Warning: failed to revert resolvectl for {payload}.")

    elif backend == "resolv.conf":
        path = Path(payload["path"])
        try:
            if payload["content"] is None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            else:
                write_resolv_conf(path, payload["content"], payload["mode"])
        except OSError as exc:
            print(f"Warning: failed to restore {path}: {exc}")


def shutdown_signal_handler(signum, frame):
    raise KeyboardInterrupt

# Configure NAT (Network Address Translation) rules for the TUN interface and the specified network and interface. It adds rules to allow forwarding between the TUN interface and the physical interface, as well as a MASQUERADE rule for outgoing traffic from the specified subnet.
def configure_nat(tun_name, network, interface, installed_rules):
    subnet = str(network)

    add_firewall_rule(
        "iptables", "filter", "FORWARD",
        [
            "-i", tun_name,
            "-o", interface,
            "-s", subnet,
            "-j", "ACCEPT"
        ],
        installed_rules
    )

    add_firewall_rule(
        "iptables", "filter", "FORWARD",
        [
            "-i", interface,
            "-o", tun_name,
            "-d", subnet,
            "-m", "conntrack",
            "--ctstate", "ESTABLISHED,RELATED",
            "-j", "ACCEPT"
        ],
        installed_rules
    )

    add_firewall_rule(
        "iptables", "nat", "POSTROUTING",
        [
            "-s", subnet,
            "-o", interface,
            "-j", "MASQUERADE"
        ],
        installed_rules
    )

    add_firewall_rule(
        "iptables", "mangle", "FORWARD",
        [
            "-p", "tcp",
            "--tcp-flags", "SYN,RST", "SYN",
            "-j", "TCPMSS",
            "--clamp-mss-to-pmtu",
        ],
        installed_rules,
    )

# Pack a handshake message with the given type and body
def pack_handshake(message_type, body):
    return bytes([message_type]) + body

# Unpack a handshake message and validate its length based on the message type
def unpack_handshake(datagram):
    if not datagram:
        raise ValueError("Missing handshake message type")
    message_type = datagram[0]
    body = datagram[1:]
    if len(body) != HANDSHAKE_BODY_LENGTHS.get(message_type):
        raise ValueError("Unknown handshake type or invalid message length")
    return message_type, body

# Noise Protocol Handshake Functions
def start_client_handshake(local_private_key, peer_public_key,local_index, timestamp):
    # Initialize the Noise protocol handshake using the IK pattern with X25519, ChaCha20-Poly1305, and SHA256
    handshake = NoiseConnection.from_name(b"Noise_IK_25519_ChaChaPoly_SHA256")
    handshake.set_as_initiator()
    # Set the local private key and the peer's public key for the handshake
    handshake.set_keypair_from_private_bytes(
        Keypair.STATIC,
        local_private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    handshake.set_keypair_from_public_bytes(
        Keypair.REMOTE_STATIC,
        peer_public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
    )
    handshake.start_handshake()
    payload = HANDSHAKE_INIT_PAYLOAD.pack(local_index, timestamp)
    first_message = bytes(handshake.write_message(payload))
    return handshake, first_message

def respond_to_client_handshake(local_private_key, peer_public_key, first_message, local_index, last_client_timestamp, ip_pool=None):
    if len(first_message) != HANDSHAKE_BODY_LENGTHS[MSG_HANDSHAKE_INIT]:
        raise ValueError("Expected a 108-byte Noise IK initiation")

    handshake = NoiseConnection.from_name(b"Noise_IK_25519_ChaChaPoly_SHA256")
    handshake.set_as_responder()

    handshake.set_keypair_from_private_bytes(
        Keypair.STATIC,
        local_private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    
    handshake.start_handshake()
    payload = handshake.read_message(first_message)

    expected_client_key = peer_public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    # Validate the handshake initiation payload length, timestamp, and client public key against the pinned key
    if len(payload) != HANDSHAKE_INIT_PAYLOAD.size:
        raise ValueError("Invalid handshake payload length")
    # Unpack the handshake initiation payload to extract the peer index and timestamp, and validate the timestamp against the last known client timestamp to prevent replay attacks
    peer_index, timestamp = HANDSHAKE_INIT_PAYLOAD.unpack(payload)
    if timestamp <= last_client_timestamp:
        raise ValueError("Stale or replayed handshake initiation")
    received_client_key = handshake.noise_protocol.handshake_state.rs.public_bytes
    # Validate the received client public key against the expected pinned key to ensure authenticity
    if received_client_key != expected_client_key:
        raise ValueError("Client public key does not match the pinned key")
    lease = None
    if ip_pool is None:
        reply_payload = SESSION_INDEX.pack(local_index)
    else:
        address = ip_pool.allocate(bytes(received_client_key))

        lease = IPv4Interface(f"{address}/{ip_pool.network.prefixlen}")
        reply_payload = LEASE_REPLY_PAYLOAD.pack(local_index,address.packed,lease.network.prefixlen)
    reply = bytes(handshake.write_message(reply_payload))
    return handshake, reply, peer_index, timestamp, lease

def ipv4_packet_address(packet, *, source):
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None

    header_length = (packet[0] & 0x0F) * 4
    total_length = int.from_bytes(packet[2:4], "big")

    if not 20 <= header_length <= total_length == len(packet):
        return None

    offset = 12 if source else 16
    return IPv4Address(packet[offset:offset + 4])


def ipv4_address_is_allowed(packet, allowed_networks, *, source):
    ip_address = ipv4_packet_address(packet, source=source)
    if ip_address is None:
        return False
    return any(ip_address in network for network in allowed_networks)

def ipv4_source_is_allowed(packet, allowed_sources):
    return ipv4_address_is_allowed(packet, allowed_sources, source=True)


def ipv4_destination_is_allowed(packet, allowed_destinations):
    return ipv4_address_is_allowed(packet, allowed_destinations, source=False)

def generate_session_index(*sessions):
    used_indices = {session.local_index for session in sessions if session is not None }
    index = randbits(32)
    while index in used_indices:
        index = randbits(32)
    return index

def select_timeout(deadlines, now):
    if not deadlines:
        return None
    return max(0.0, min(deadlines) - now)


def read_ready_tun_packets(tun_fd, limit=IO_BATCH_LIMIT):
    packets = []
    for _ in range(limit):
        readable, _, _ = select.select([tun_fd], [], [], 0)
        if not readable:
            break
        try:
            packets.append(os.read(tun_fd, 2048))
        except OSError as exc:
            if exc.errno != errno.EIO:
                raise
            packets.append(b"")
            break
    return packets

def send_transport(sock, session, packet, endpoint):
    try:
        datagram = session.seal(packet)
    except SessionExpired:
        return

    sock.sendto(datagram, endpoint)


@dataclass(frozen=True)
class PeerConfig:
    public_key_path: Path
    allowed_networks: tuple[IPv4Network, ...]
    routes: tuple[IPv4Network, ...]
    remote_ip: IPv4Address | None = None

def parse_network_list(value, field_name):
    if not isinstance(value, list):
        raise ValueError(f"{field_name} must be a list")

    networks = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be CIDR strings")
        try:
            networks.append(IPv4Network(item))
        except ValueError as exc:
            raise ValueError(
                f"Invalid {field_name} entry {item!r}: {exc}"
            ) from exc

    return tuple(networks)

def parse_peer_entry(raw_peer, base_dir, label):
    if not isinstance(raw_peer, dict):
        raise ValueError(f"{label} must be an object")

    allowed_fields = {
        "public_key",
        "allowed_networks",
        "routes",
        "remote_ip",
    }
    unknown = set(raw_peer) - allowed_fields
    if unknown:
        names = ", ".join(sorted(unknown))
        raise ValueError(f"{label} has unknown fields: {names}")
    
    raw_public_key = raw_peer.get("public_key")
    if not isinstance(raw_public_key, str) or not raw_public_key:
        raise ValueError(
            f"{label}.public_key must be a non-empty string"
        )

    public_key_path = Path(raw_public_key)
    if not public_key_path.is_absolute():
        public_key_path = base_dir / public_key_path

    allowed_networks = parse_network_list(
        raw_peer.get("allowed_networks", []),
        f"{label}.allowed_networks",
    )
    routes = parse_network_list(
        raw_peer.get("routes", []),
        f"{label}.routes",
    )

    for route in routes:
        if route.prefixlen == 0:
            raise ValueError(
                f"{label} cannot contain a default route"
            )
        if not any(
            route.subnet_of(network)
            for network in allowed_networks
        ):
            raise ValueError(
                f"{label} route {route} is not covered by "
                "allowed_networks"
            )

    raw_remote_ip = raw_peer.get("remote_ip")
    if raw_remote_ip is None:
        remote_ip = None
    elif not isinstance(raw_remote_ip, str):
        raise ValueError(
            f"{label}.remote_ip must be a string or null"
        )
    else:
        try:
            remote_ip = IPv4Address(raw_remote_ip)
        except ValueError as exc:
            raise ValueError(
                f"Invalid {label}.remote_ip "
                f"{raw_remote_ip!r}: {exc}"
            ) from exc

    return PeerConfig(
        public_key_path=public_key_path,
        allowed_networks=allowed_networks,
        routes=routes,
        remote_ip=remote_ip,
    )

def parse_peer_configs(document, base_dir):
    if not isinstance(document, dict) or set(document) != {"peers"}:
        raise ValueError(
            "Peer config must be an object with exactly a peers field"
        )

    raw_peers = document["peers"]
    if not isinstance(raw_peers, list) or not raw_peers:
        raise ValueError("peers must be a non-empty list")

    peers = []
    seen_paths = set()
    seen_networks = []
    for index, raw_peer in enumerate(raw_peers):
        label = f"peers[{index}]"
        peer = parse_peer_entry(raw_peer, base_dir, label)

        if peer.public_key_path in seen_paths:
            raise ValueError(
                f"{label} reuses public_key {peer.public_key_path}"
            )
        seen_paths.add(peer.public_key_path)

        for network in peer.allowed_networks:
            for previous_label, previous_network in seen_networks:
                if network.overlaps(previous_network):
                    raise ValueError(
                        f"{label} allowed network {network} overlaps "
                        f"{previous_label} {previous_network}"
                    )

        for network in peer.allowed_networks:
            seen_networks.append((label, network))

        peers.append(peer)
    return tuple(peers)

def load_peer_configs(path):
    try:
        document = json.loads(path.read_text())
    except OSError as exc:
        raise ValueError(
            f"Cannot read peer config {path}: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in peer config {path}: {exc}"
        ) from exc

    return parse_peer_configs(document, path.parent)

def peer_allows_address(peer, address):
    remote_ip = peer.remote_ip
    return remote_ip is None or address[0] == str(remote_ip)


def validate_server_peer(peer, tun_ip, dynamic_ip):
    if not dynamic_ip and not peer.allowed_networks:
        raise ValueError("Static server peers require allowed_networks")

    if dynamic_ip:
        for network in peer.allowed_networks:
            if network.overlaps(tun_ip.network):
                raise ValueError(
                    f"Allowed network {network} overlaps the IP pool"
                )

    for network in peer.routes:
        if network.prefixlen == 0:
            raise ValueError(
                "Default routes are unsupported in split tunneling"
            )

        if peer.remote_ip is not None and peer.remote_ip in network:
            raise ValueError(
                f"Tunnel route {network} overlaps the peer's physical IP"
            )

        if network.overlaps(tun_ip.network):
            raise ValueError(
                f"Tunnel route {network} overlaps the local tunnel subnet"
            )

        if not any(
            network.subnet_of(allowed)
            for allowed in peer.allowed_networks
        ):
            raise ValueError(
                f"Route {network} must be covered by allowed networks"
            )

# Configurations that are common between the client and the server
@dataclass(frozen=True)
class EndpointConfig:
    bind_ip: IPv4Address
    local_port: int
    remote_ip: IPv4Address
    remote_port: int
    tun_name: str
    private_key_path: Path
    peer_public_key_path: Path
    tun_ip: IPv4Interface | None
    allowed_networks: tuple[IPv4Network, ...]
    routes: tuple[IPv4Network, ...]
    dynamic_ip: bool
    enable_forwarding: bool
    restrict_peer_address: bool

# Configurations that are client only
@dataclass(frozen=True)
class ClientConfig(EndpointConfig):
    full_tunnel: bool
    block_ipv6: bool
    dns_servers: tuple[IPv4Address, ...]
    dns_domains: tuple[str, ...]

#Configurations that are server only
@dataclass(frozen=True)
class ServerConfig:
    bind_ip: IPv4Address
    local_port: int
    tun_name: str
    private_key_path: Path
    tun_ip: IPv4Interface
    dynamic_ip: bool
    enable_forwarding: bool
    nat_interface: str | None
    lease_file: Path | None
    peer_config_path: Path | None
    peers: tuple[PeerConfig, ...]

@dataclass(frozen=True)
class Credentials:
    local_private_key: X25519PrivateKey
    peer_public_key: X25519PublicKey

@dataclass(frozen=True)
class ServerPeer:
    config: PeerConfig
    public_key: X25519PublicKey
    key_bytes: bytes


@dataclass(frozen=True)
class ServerCredentials:
    local_private_key: X25519PrivateKey
    peers: tuple[ServerPeer, ...]


def effective_tun_name(args):
    return args.tun_name or ("tun0" if args.mode == "client" else "tun1")


def effective_remote_ip(args):
    if args.remote_ip is not None:
        return args.remote_ip
    if args.mode == "client":
        return IPv4Address("192.168.56.101")
    return IPv4Address("192.168.56.1")

def load_private_key(parser, path):
    try:
        key = serialization.load_pem_private_key(
            path.read_bytes(),
            password=None,
        )
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        parser.error(f"Cannot load --private-key: {exc}")

    if not isinstance(key, X25519PrivateKey):
        parser.error("--private-key must contain an X25519 private key")

    return key

def read_public_key(path):
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError(f"Cannot load peer public key {path}: {exc}") from exc

    if not isinstance(key, X25519PublicKey):
        raise ValueError(f"Peer public key {path} is not an X25519 public key")

    return key


def load_public_key(parser, path):
    try:
        return read_public_key(path)
    except ValueError as exc:
        parser.error(str(exc))

def load_credentials(parser, private_key_path, peer_public_key_path):
    local_private_key = load_private_key(parser, private_key_path)
    peer_public_key = load_public_key(parser, peer_public_key_path)
    return Credentials(local_private_key, peer_public_key)

def build_server_peers(peers):
    loaded = []
    seen_keys = set()

    for peer in peers:
        public_key = read_public_key(peer.public_key_path)
        key_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if key_bytes in seen_keys:
            raise ValueError(
                f"Duplicate peer public key: {peer.public_key_path}"
            )
        seen_keys.add(key_bytes)
        loaded.append(
            ServerPeer(
                config=peer,
                public_key=public_key,
                key_bytes=key_bytes,
            )
        )

    return tuple(loaded)

def load_server_credentials(parser, private_key_path, peers):
    local_private_key = load_private_key(parser, private_key_path)
    try:
        loaded_peers = build_server_peers(peers)
    except ValueError as exc:
        parser.error(str(exc))

    return ServerCredentials(
        local_private_key=local_private_key,
        peers=loaded_peers,
    )

def load_server_peer_reload(config):
    if config.peer_config_path is None:
        raise ValueError("Server was not started with --peer-config")

    peers = load_peer_configs(config.peer_config_path)
    for peer in peers:
        validate_server_peer(peer, config.tun_ip, config.dynamic_ip)

    return build_server_peers(peers)

def apply_server_peer_reload(config, state, ip_pool, current_peers, reloaded_peers):
    current_keys = {peer.key_bytes for peer in current_peers}
    reloaded_keys = {peer.key_bytes for peer in reloaded_peers}
    removed_keys = current_keys - reloaded_keys

    if ip_pool is not None and removed_keys:
        current_leases = ip_pool.export_leases()
        remaining_leases = {
            peer_key: address
            for peer_key, address in current_leases.items()
            if peer_key not in removed_keys
        }

        if remaining_leases != current_leases:
            if config.lease_file is not None:
                save_lease_file(
                    config.lease_file,
                    ip_pool.network,
                    remaining_leases,
                )
            ip_pool.restore_leases(remaining_leases)

    state.discard_sessions_for_peers(removed_keys)
    return reloaded_peers


def endpoint_fields(args, tun_name, remote_ip):
    return {
        "bind_ip": args.bind_ip,
        "local_port": args.local_port,
        "remote_ip": IPv4Address(remote_ip),
        "remote_port": args.remote_port,
        "tun_name": tun_name,
        "private_key_path": args.private_key,
        "peer_public_key_path": args.peer_public_key,
        "tun_ip": args.tun_ip,
        "allowed_networks": tuple(args.allowed_ip),
        "routes": tuple(args.route),
        "dynamic_ip": args.dynamic_ip,
        "enable_forwarding": args.enable_forwarding,
        "restrict_peer_address": (
            args.full_tunnel or args.remote_ip is not None
        ),
    }

def make_config(args, tun_name, remote_ip, peers=None):
    fields = endpoint_fields(args, tun_name, remote_ip)

    if args.mode == "client":
        return ClientConfig(
            **fields,
            full_tunnel=args.full_tunnel,
            block_ipv6=args.block_ipv6,
            dns_servers=tuple(args.dns),
            dns_domains=tuple(args.dns_domain),
        )
    if peers is None:
        peers = (
            PeerConfig(
                public_key_path=args.peer_public_key,
                allowed_networks=tuple(args.allowed_ip),
                routes=tuple(args.route),
                remote_ip=args.remote_ip,
            ),
        )

    return ServerConfig(
        bind_ip=args.bind_ip,
        local_port=args.local_port,
        tun_name=tun_name,
        private_key_path=args.private_key,
        tun_ip=args.tun_ip,
        dynamic_ip=args.dynamic_ip,
        enable_forwarding=args.enable_forwarding,
        nat_interface=args.nat_interface,
        peers=tuple(peers),
        lease_file=args.lease_file,
        peer_config_path=args.peer_config
    )

def run_server(config, credentials, parser):
    tun_name = config.tun_name
    local_private_key = credentials.local_private_key
    peers = credentials.peers
    peers_by_key = {peer.key_bytes: peer for peer in peers}
    peer_keys = tuple(peers_by_key)

    ip_pool = None
    if config.dynamic_ip:
        try:
            ip_pool = IPPool(config.tun_ip.network, config.tun_ip.ip)
        except ValueError as exc:
            parser.error(str(exc))

        if config.lease_file is not None:
            try:
                saved_leases = load_lease_file(
                    config.lease_file,
                    config.tun_ip.network,
                    allowed_peer_keys=set(peer_keys),
                )
                ip_pool.restore_leases(saved_leases)
            except ValueError as exc:
                parser.error(str(exc))

    tun_fd = create_tun(tun_name)
    set_mtu(tun_name, 1420)
    configure_tun(tun_name, config.tun_ip)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((str(config.bind_ip), config.local_port))

    state = ServerState()
    tun_read_retry_at = 0.0
    installed_routes = []
    installed_firewall_rules = []
    forwarding_changed = False

    reload_requested = False
    wakeup_reader, wakeup_writer = socket.socketpair()
    wakeup_reader.setblocking(False)
    wakeup_writer.setblocking(False)

    def request_peer_reload(signum, frame):
        nonlocal reload_requested
        reload_requested = True

    signal.set_wakeup_fd(wakeup_writer.fileno(),warn_on_full_buffer=False,)
    signal.signal(signal.SIGTERM, shutdown_signal_handler)
    signal.signal(signal.SIGHUP, request_peer_reload)

    try:
        if config.enable_forwarding:
            previous_forwarding = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
            if previous_forwarding == "0":
                set_ipv4_forwarding(True)
                forwarding_changed = True

        if config.nat_interface:
            configure_nat(tun_name, config.tun_ip.network, config.nat_interface, installed_firewall_rules,)

        while True:
            if reload_requested:
                reload_requested = False
                try:
                    reloaded_peers = load_server_peer_reload(config)
                    reloaded_peers = apply_server_peer_reload(config,state,ip_pool,peers,reloaded_peers,)
                except (ValueError, OSError) as exc:
                    print(f"Peer reload failed: {exc}")
                else:
                    peers = reloaded_peers
                    peers_by_key = {peer.key_bytes: peer for peer in peers}
                    peer_keys = tuple(peers_by_key)
                    print(f"Reloaded peer configuration: {len(peers)} peer(s).")
            
            now = monotonic()

            if state.discard_expired_sessions(now):
                print("Expired transport session discarded.")

            state.discard_expired_pending(now)

            if config.dynamic_ip:
                for peer_key_bytes in peer_keys:
                    active_session = state.active_for(peer_key_bytes)
                    last_rx = state.last_rx_for(peer_key_bytes)
                    if (active_session is not None
                        and last_rx is not None
                        and now - last_rx >= LEASE_IDLE_TIMEOUT):
                        state.clear_active_sessions(peer_key_bytes)
                        print("Client inactivity timeout reached.")

            sync_tunnel_routes(tun_name,state.active_kernel_routes(),installed_routes,)
            # Compute the next wake-up time
            readers = [sock, wakeup_reader]
            deadlines = []

            deadlines.extend(state.pending_deadlines())
            deadlines.extend(state.session_deadlines())

            if config.dynamic_ip:
                for peer_key_bytes in peer_keys:
                    last_rx = state.last_rx_for(peer_key_bytes)
                    if (state.active_for(peer_key_bytes) is not None
                        and last_rx is not None):
                        deadlines.append(last_rx + LEASE_IDLE_TIMEOUT)

            if state.has_active_sessions():
                if now >= tun_read_retry_at:
                    readers.append(tun_fd)
                else:
                    deadlines.append(tun_read_retry_at)

            timeout = select_timeout(deadlines, monotonic())

            readable, _, _ = select.select(readers, [], [], timeout)
            if not readable:
                continue
            if wakeup_reader in readable:
                while True:
                    try:
                        wakeup_reader.recv(1024)
                    except BlockingIOError:
                        break
                continue
            # Egress from TUN
            if tun_fd in readable:
                for packet in read_ready_tun_packets(tun_fd):
                    if packet == b"":
                        tun_read_retry_at = monotonic() + 0.1
                        continue

                    destination = ipv4_packet_address(packet, source=False)
                    if destination is not None:
                        session = state.active_session_for_destination(destination)
                        if session is not None:
                            send_transport(
                                sock,
                                session,
                                packet,
                                state.endpoint_for(session).address,
                            )

            # Receive UDP and dispatch transport packets
            if sock not in readable:
                continue
            
            data, addr = sock.recvfrom(4096)

            if not any(
                peer_allows_address(peer.config, addr)
                for peer in peers
            ):
                continue

            if data and data[0] == MSG_TRANSPORT:
                if len(data) < TRANSPORT_HEADER.size + AEAD_TAG_SIZE:
                    continue
                _, receiver_index, _ = TRANSPORT_HEADER.unpack_from(data)

                session = state.lookup_session(receiver_index)
                if session is None:
                    continue

                owner_key = state.session_owners.get(session.local_index)
                owner = peers_by_key.get(owner_key)
                if owner is None or not peer_allows_address(owner.config, addr):
                    continue
                
                try:
                    counter, packet = session.open(data)
                except (InvalidTag, ValueError):
                    continue

                if packet and not ipv4_source_is_allowed(packet, session.allowed_sources,):
                    continue
                
                # Activate a pending server session
                if state.pending_for_session(session) is not None:
                    state.activate_pending(session, addr, counter)
                    print("New transport session activated.")
                else:
                    state.observe_endpoint(session, addr, counter)

                if config.dynamic_ip:
                    state.mark_rx_for_session(session, monotonic())

                if packet == b"":
                    send_transport(sock, session, b"", state.endpoint_for(session).address)
                    continue

                try:
                    os.write(tun_fd, packet)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    continue
                continue
            # Server Handshake Initiation
            try:
                message_type, body = unpack_handshake(data)
            except ValueError:
                continue

            if message_type != MSG_HANDSHAKE_INIT:
                continue

            pending = state.pending_by_init(body)
            if pending is not None:
                owner_key = state.session_owners.get(pending.session.local_index)
                owner = peers_by_key.get(owner_key)
                if owner is not None and peer_allows_address(owner.config, addr):
                    cached_reply = pending.cached_reply_for(addr)
                    if cached_reply is not None:
                        sock.sendto(cached_reply, addr)
                continue

            server_index = generate_session_index(*state.sessions.values())
            matching_peers = [peer for peer in peers if peer_allows_address(peer.config, addr)]

            for peer in matching_peers:
                try:
                    handshake, reply, client_peer_index, timestamp, lease = (
                        respond_to_client_handshake(
                            local_private_key,
                            peer.public_key,
                            body,
                            server_index,
                            state.peer_for(peer.key_bytes).last_client_timestamp,
                            ip_pool=ip_pool,
                        )
                    )
                except (ValueError, InvalidTag, NoiseValueError):
                    continue

                selected_peer = peer
                break

            if selected_peer is None:
                continue

            peer = selected_peer

            # Commit the pending handshake
            session_allowed_sources = list(peer.config.allowed_networks)
            session_allowed_destinations = list(peer.config.allowed_networks)
            if lease is not None:
                lease_network = IPv4Network(f"{lease.ip}/32")
                session_allowed_sources.append(lease_network)
                session_allowed_destinations.append(lease_network)

            pending_session = SessionEntry(
                transport=TransportSession(
                    handshake,
                    local_index=server_index,
                    peer_index=client_peer_index,
                ),
                allowed_sources=tuple(session_allowed_sources),
                allowed_destinations=tuple(session_allowed_destinations),
                kernel_routes=tuple(peer.config.routes),
            )
            state.peer_for(peer.key_bytes).last_client_timestamp = timestamp

            reply_type = (MSG_HANDSHAKE_LEASE_REPLY if lease is not None else MSG_HANDSHAKE_REPLY)
            reply_datagram = pack_handshake(reply_type, reply)

            if lease is not None:
                if config.lease_file is not None:
                    try:
                        save_lease_file(
                            config.lease_file,
                            ip_pool.network,
                            ip_pool.export_leases(),
                        )
                    except OSError as exc:
                        parser.error(
                            f"Cannot write lease file {config.lease_file}: {exc}"
                        )

                print(f"Assigned client tunnel address: {lease}")

            state.add_pending(peer.key_bytes, 
            PendingHandshake (session=pending_session,
                    init_body=body,
                    reply_datagram=reply_datagram,
                    reply_endpoint=addr,
                    deadline=monotonic() + HANDSHAKE_TIMEOUT,
                )
            )

            sock.sendto(reply_datagram, addr)
            print("Noise reply sent. Waiting for authenticated transport.")
    except KeyboardInterrupt:
        print("\n[!] Exiting...")
    finally:
        signal.set_wakeup_fd(-1)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        wakeup_reader.close()
        wakeup_writer.close()
        remove_tunnel_routes(tun_name, installed_routes)
        remove_firewall_rules(installed_firewall_rules)
        os.close(tun_fd)
        sock.close()

        if forwarding_changed:
            set_ipv4_forwarding(False)

def run_client(config, credentials):
    tun_name = config.tun_name
    remote_ip = str(config.remote_ip)
    current_tun_ip = config.tun_ip
    local_private_key = credentials.local_private_key
    peer_public_key = credentials.peer_public_key

    tun_fd = create_tun(tun_name)
    set_mtu(tun_name, 1420)

    if current_tun_ip is not None:
        configure_tun(tun_name, current_tun_ip)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((str(config.bind_ip), config.local_port))

    installed_routes = []
    installed_firewall_rules = []
    peer_route = None
    forwarding_changed = False
    dns_state = None
    client_handshake = None
    client_session = None
    pending_client_session = None
    client_init_datagram = None
    client_retry_at = None
    client_deadline = None
    peer_endpoint = None
    endpoint_counter = -1
    tun_read_retry_at = 0.0

    signal.signal(signal.SIGTERM, shutdown_signal_handler)
    signal.signal(signal.SIGHUP, shutdown_signal_handler)
    try:
        if config.full_tunnel or config.block_ipv6:
            add_firewall_rule(
                "ip6tables",
                "filter",
                "OUTPUT",
                ["!", "-o", "lo", "-j", "REJECT"],
                installed_firewall_rules,
            )

        if config.full_tunnel:
            peer_route = add_peer_route(remote_ip, tun_name)
            tunnel_routes = [
                IPv4Network("0.0.0.0/1"),
                IPv4Network("128.0.0.0/1"),
            ]
        else:
            tunnel_routes = config.routes

        if not config.dynamic_ip:
            add_tunnel_routes(
                tun_name,
                tunnel_routes,
                installed_routes,
            )

        if not config.dynamic_ip and config.dns_servers:
            dns_state = configure_dns(
                tun_name,
                config.dns_servers,
                config.dns_domains,
                full_tunnel=config.full_tunnel,
            )

        if config.enable_forwarding:
            previous_forwarding = Path(
                "/proc/sys/net/ipv4/ip_forward"
            ).read_text().strip()

            if previous_forwarding == "0":
                set_ipv4_forwarding(True)
                forwarding_changed = True
        next_handshake_at = 0.0
        handshake_endpoint = None
        client_keepalive_at = None
        client_last_rx = None
        last_sent_timestamp = -1
        server_endpoint = (remote_ip, config.remote_port)

        while True:
            now = monotonic()

            if client_session is not None and client_session.is_expired(now):
                client_session = None
                client_keepalive_at = None
                client_last_rx = None

                if client_deadline is None and next_handshake_at is None:
                    next_handshake_at = now

                print("Expired transport session discarded.")

            if client_deadline is not None:
                if now >= client_deadline:
                    client_handshake = None
                    client_deadline = None
                    client_init_datagram = None
                    pending_client_session = None
                    client_retry_at = None
                    next_handshake_at = now + HANDSHAKE_RETRY_INTERVAL
                    print("Handshake timed out. Retrying...")

                elif now >= client_retry_at:
                    if client_handshake is not None:
                        sock.sendto(client_init_datagram,handshake_endpoint,)
                    else:
                        send_transport(sock,pending_client_session,b"",handshake_endpoint,)

                    client_retry_at = now + HANDSHAKE_RETRY_INTERVAL

            if (config.dynamic_ip
                and current_tun_ip is not None
                and client_session is None
                and pending_client_session is None):
                subprocess.run(["ip", "addr", "del", str(current_tun_ip), "dev", tun_name],check=True,)
                current_tun_ip = None
            if client_session is not None:
                if now >= client_keepalive_at:
                    send_transport(sock,client_session,b"",peer_endpoint,)
                    client_keepalive_at = now + KEEPALIVE_INTERVAL

                if (client_deadline is None
                    and next_handshake_at is None
                    and (client_session.needs_rekey(now) or now - client_last_rx >= PEER_DEAD_TIMEOUT)):
                    next_handshake_at = now

            if (client_deadline is None
                and next_handshake_at is not None
                and now >= next_handshake_at):
                handshake_endpoint = peer_endpoint or server_endpoint
                client_index = generate_session_index(client_session)
                last_sent_timestamp = max(time_ns(),last_sent_timestamp + 1,)

                client_handshake, initiation = start_client_handshake(local_private_key,peer_public_key,client_index,last_sent_timestamp,)

                client_init_datagram = pack_handshake(MSG_HANDSHAKE_INIT,initiation,)
                sock.sendto(client_init_datagram, handshake_endpoint)

                client_retry_at = now + HANDSHAKE_RETRY_INTERVAL
                client_deadline = now + HANDSHAKE_TIMEOUT
                next_handshake_at = None

            readers = [sock]
            deadlines = [deadline for deadline in (client_retry_at,client_deadline,next_handshake_at,client_keepalive_at,) if deadline is not None]

            if (client_session is not None
                and client_deadline is None
                and next_handshake_at is None):
                deadlines.append(client_last_rx + PEER_DEAD_TIMEOUT)

            if client_session is not None:
                deadlines.append(client_session.created_at + REJECT_AFTER_TIME)

                if client_deadline is None and next_handshake_at is None:
                    deadlines.append(client_session.created_at + REKEY_AFTER_TIME)

                if now >= tun_read_retry_at:
                    readers.append(tun_fd)
                else:
                    deadlines.append(tun_read_retry_at)

            timeout = select_timeout(deadlines, monotonic())

            readable, _, _ = select.select(readers, [], [], timeout)
            if not readable:
                continue
            if tun_fd in readable:
                for packet in read_ready_tun_packets(tun_fd):
                    if packet == b"":
                        tun_read_retry_at = monotonic() + 0.1
                        continue

                    if (client_session is not None
                        and ipv4_destination_is_allowed(
                            packet,
                            client_session.allowed_destinations,
                        )):
                        send_transport(
                            sock,
                            client_session,
                            packet,
                            peer_endpoint,
                        )
            if sock not in readable:
                continue

            data, addr = sock.recvfrom(4096)

            if config.restrict_peer_address and addr[0] != remote_ip:
                continue

            if data and data[0] == MSG_TRANSPORT:
                if len(data) < TRANSPORT_HEADER.size + AEAD_TAG_SIZE:
                    continue

                _, receiver_index, _ = TRANSPORT_HEADER.unpack_from(data)

                if (pending_client_session is not None
                    and receiver_index == pending_client_session.local_index):
                    session = pending_client_session
                elif (client_session is not None
                    and receiver_index == client_session.local_index):
                    session = client_session
                else:
                    continue

                try:
                    counter, packet = session.open(data)
                except (InvalidTag, ValueError):
                    continue

                if packet and not ipv4_source_is_allowed(packet,session.allowed_sources,):
                    continue
                if session is pending_client_session:
                    pending_client_session.activate()
                    client_session = pending_client_session
                    pending_client_session = None
                    client_retry_at = None
                    client_deadline = None
                    client_init_datagram = None
                    client_keepalive_at = monotonic() + KEEPALIVE_INTERVAL
                    peer_endpoint = addr
                    endpoint_counter = counter
                    print("New transport session activated.")
                elif counter > endpoint_counter:
                    peer_endpoint = addr
                    endpoint_counter = counter

                client_last_rx = monotonic()

                if packet == b"":
                    continue

                try:
                    os.write(tun_fd, packet)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise

                continue
            try:
                message_type, body = unpack_handshake(data)
            except ValueError:
                continue

            expected_reply_type = (MSG_HANDSHAKE_LEASE_REPLY if config.dynamic_ip else MSG_HANDSHAKE_REPLY)

            if message_type != expected_reply_type:
                continue

            if client_handshake is None or addr != handshake_endpoint:
                continue

            try:
                payload = client_handshake.read_message(body)

                if config.dynamic_ip:
                    server_peer_index, assigned_ip = decode_lease_reply(payload)

                    if IPv4Address(remote_ip) in assigned_ip.network:
                        raise ValueError("Assigned subnet overlaps the VPN server IP.")

                    if any(network.overlaps(assigned_ip.network) for network in config.routes):
                        raise ValueError("Assigned subnet overlaps a tunnel route.")

                    if current_tun_ip is None:
                        configure_tun(tun_name, assigned_ip)

                        if not installed_routes:
                            add_tunnel_routes(tun_name,tunnel_routes,installed_routes,)

                        if config.dns_servers:
                            if dns_state is None:
                                dns_state = configure_dns(tun_name,config.dns_servers,config.dns_domains,full_tunnel=config.full_tunnel,)
                            elif dns_state[0] == "resolvectl":
                                apply_resolvectl_dns(tun_name,config.dns_servers,config.dns_domains,full_tunnel=config.full_tunnel,)

                        current_tun_ip = assigned_ip
                        print(f"Configured {tun_name} with {current_tun_ip}")

                    elif assigned_ip != current_tun_ip:
                        raise ValueError("Server changed the existing IP lease.")
                else:
                    server_peer_index = decode_session_index(payload)
            except (ValueError, InvalidTag, NoiseValueError):
                client_deadline = monotonic()
                continue

            pending_client_session = SessionEntry(
                transport=TransportSession(
                    client_handshake,
                    local_index=client_index,
                    peer_index=server_peer_index,
                ),
                allowed_sources=tuple(config.allowed_networks),
                allowed_destinations=tuple(config.allowed_networks),
                kernel_routes=tuple(config.routes),
            )
            client_handshake = None

            send_transport(sock,pending_client_session,b"",handshake_endpoint,)
            client_retry_at = monotonic() + HANDSHAKE_RETRY_INTERVAL
            print("Noise reply verified. Client transport keys ready.")
    except KeyboardInterrupt:
        print("\n[!] Exiting...")
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

        restore_dns(dns_state)
        remove_tunnel_routes(tun_name, installed_routes)

        if peer_route is not None:
            subprocess.run(["ip", "-4", "route", "del", *peer_route],check=False,)

        remove_firewall_rules(installed_firewall_rules)
        os.close(tun_fd)
        sock.close()

        if forwarding_changed:
            set_ipv4_forwarding(False)

def main():
    parser = argparse.ArgumentParser(description="Run a VPN endpoint.")
    parser.add_argument("--full-tunnel",action="store_true",help="Route client IPv4 internet traffic through the VPN.")
    parser.add_argument("--nat-interface",help="Server's outgoing network interface for NAT.")
    parser.add_argument("--tun-name", help="TUN interface name.")
    parser.add_argument("--bind-ip",type=IPv4Address,default=IPv4Address("0.0.0.0"))
    parser.add_argument("--remote-ip", type=IPv4Address)
    parser.add_argument("--local-port", type=int, default=LOCALPORT)
    parser.add_argument("--remote-port", type=int, default=REMOTEPORT)
    parser.add_argument("--route",action="append",type=IPv4Network,default=[],metavar="CIDR",help="Destination network to route through the tunnel. Repeat as needed.")
    parser.add_argument("--enable-forwarding",action="store_true",    help="Enable IPv4 forwarding for gateway operation.")
    parser.add_argument("--tun-ip", type=IPv4Interface, help="Local IPv4 address with subnet prefix.",)
    parser.add_argument("--private-key", type=Path, required=True)
    parser.add_argument("--peer-public-key", type=Path)
    parser.add_argument("--peer-config",type=Path,help="Server-only JSON peer list. Cannot be combined with --peer-public-key, --allowed-ip, --route, or --remote-ip.",)
    parser.add_argument("--lease-file",type=Path,help="Server-only JSON dynamic lease state file. Requires --dynamic-ip.",)
    parser.add_argument("--dynamic-ip",action="store_true",help="Enable dynamic tunnel IP leasing.")
    parser.add_argument("--mode", choices=("client", "server"), required=True)
    parser.add_argument("--allowed-ip", action="append", type=IPv4Network,default=[], metavar="CIDR", help="Allowed inner IPv4 source prefix for the peer. Repeat as needed.",)
    parser.add_argument("--dns",action="append",type=IPv4Address,default=[],metavar="IPV4",help="DNS server IPv4 address to use over the VPN (client mode). Repeat as needed.",)
    parser.add_argument("--dns-domain",action="append",default=[],metavar="DOMAIN",help="Domain suffix to resolve via --dns in split-tunnel mode (e.g. corp.internal).",)
    parser.add_argument("--block-ipv6",action="store_true",help="Reject outbound IPv6 traffic except loopback while the VPN is active.",)
    args = parser.parse_args()

    using_peer_config = args.mode == "server" and args.peer_config is not None

    if args.mode == "client":
        if args.peer_public_key is None:
            parser.error("--peer-public-key is required in client mode.")
        if args.peer_config is not None:
            parser.error("--peer-config requires server mode.")
    else:
        if (args.peer_public_key is None) == (args.peer_config is None):
            parser.error(
                "Server mode requires exactly one of --peer-public-key or --peer-config."
            )
        if args.peer_config is not None and (
            args.allowed_ip or args.route or args.remote_ip is not None
        ):
            parser.error(
                "--peer-config cannot be combined with --allowed-ip, --route, or --remote-ip."
            )
    tun_name = effective_tun_name(args)
    remote_ip = str(effective_remote_ip(args))
    dynamic_client = args.mode == "client" and args.dynamic_ip
    dynamic_server = args.mode == "server" and args.dynamic_ip

    if args.lease_file is not None:
        if args.mode != "server":
            parser.error("--lease-file requires server mode.")
        if not args.dynamic_ip:
            parser.error("--lease-file requires --dynamic-ip.")

    if args.block_ipv6 and args.mode != "client":
        parser.error("--block-ipv6 requires client mode.")
    
    if dynamic_client:
        if args.tun_ip is not None:
            parser.error("Dynamic clients must omit --tun-ip.")
    elif args.tun_ip is None:
        parser.error("--tun-ip is required.")

    if not dynamic_server and not args.allowed_ip and not using_peer_config:
        parser.error("--allowed-ip is required.")

    if dynamic_server and any(network.overlaps(args.tun_ip.network) for network in args.allowed_ip):
        parser.error("Manually allowed networks must not overlap the IP pool.") # To prevent having two clients having same ip address (one manually configured while other through dyamic routing)

    current_tun_ip = args.tun_ip

    if len(tun_name.encode()) > 15:
        parser.error("TUN interface name is too long.")

    if not all (1 <= port <= 65535 for port in (args.local_port, args.remote_port)):
        parser.error("Invalid UDP port.")

    if args.full_tunnel:
        if args.mode != "client":
            parser.error("--full-tunnel requires client mode.")

        if args.route:
            parser.error("--full-tunnel cannot be combined with --route.")

        if IPv4Network("0.0.0.0/0") not in args.allowed_ip:
            parser.error("Full tunneling requires --allowed-ip 0.0.0.0/0.")

        if (current_tun_ip is not None and IPv4Address(remote_ip) in args.tun_ip.network):
            parser.error("Tunnel subnet overlaps the VPN server's physical IP.")

    if args.nat_interface:
        if args.mode != "server":
            parser.error("--nat-interface requires server mode.")

        if not args.enable_forwarding:
            parser.error("NAT requires --enable-forwarding.")

        if args.nat_interface in (tun_name, "lo"):
            parser.error("Invalid NAT outgoing interface.")

    for network in args.route:
        if network.prefixlen == 0:
            parser.error("Default routes are unsupported in split tunneling.")

        if IPv4Address(remote_ip) in network:
            # Prevents routing loops
            parser.error("Tunnel route overlaps the peer's physical IP.")

        if (current_tun_ip is not None and network.overlaps(args.tun_ip.network)):
            #Prevent overlapping routes with the local tunnel subnet to avoid routing conflicts
            parser.error("Tunnel route overlaps the local tunnel subnet.")

        if not any(network.subnet_of(allowed) for allowed in args.allowed_ip):
            # If the route is not covered by any allowed IP, raise an error
            parser.error(f"Route {network} must be covered by --allowed-ip.")

    if args.dns or args.dns_domain:
        if args.mode != "client":
            parser.error("--dns and --dns-domain require client mode.")

        if args.dns_domain and not args.dns:
            parser.error("--dns-domain requires at least one --dns server.")

        if args.full_tunnel and args.dns_domain:
            parser.error("--dns-domain cannot be combined with --full-tunnel.")

        for domain in args.dns_domain:
            labels = domain.split(".")
            if (not domain or len(domain) > 253 or not domain.isascii() or any(not label or len(label) > 63 or label[0] == "-" or label[-1] == "-" or not all(ch.isalnum() or ch == "-" for ch in label) for label in labels)):
                parser.error(f"Invalid --dns-domain: {domain!r}")

        for dns_ip in args.dns:
            try:
                validate_dns_server_address(dns_ip, remote_ip, args.allowed_ip)
            except ValueError as exc:
                parser.error(str(exc))

        if not args.full_tunnel and not dynamic_client:
            for dns_ip in args.dns:
                if not (dns_ip in args.tun_ip.network or any(dns_ip in route for route in args.route)):
                    parser.error(f"DNS server {dns_ip} is not routed through the tunnel.")

    server_peers = None
    if using_peer_config:
        try:
            server_peers = load_peer_configs(args.peer_config)
            for peer in server_peers:
                validate_server_peer(peer, args.tun_ip, dynamic_server)
        except ValueError as exc:
            parser.error(str(exc))

    config = make_config(args, tun_name, remote_ip, peers=server_peers)

    if isinstance(config, ServerConfig):
        credentials = load_server_credentials(
            parser,
            args.private_key,
            config.peers,
        )
        run_server(config, credentials, parser)
        return

    credentials = load_credentials(
        parser,
        args.private_key,
        args.peer_public_key,
    )
    run_client(config, credentials)


if __name__ == "__main__":
    main()
