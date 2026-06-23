"""
pqchat.cli — command-line entry point.

Subcommands:
    pqchat init      [--sig ALG] [--nick NAME]      create an encrypted identity
    pqchat join ROOM [--nick] [--kem] [--sig] [--aead] [--passphrase]
                     [--port N] [--no-mdns] [--connect HOST:PORT ...]
                     [--simple] [--persist-history]      join/host a room (mesh)
    pqchat connect HOST:PORT [...]                  direct link to one peer (1:1)
    pqchat discover  [--timeout S]                  list PQChat peers on the LAN
    pqchat id                                       show your identity fingerprint
    pqchat peers                                    list pinned known peers
    pqchat suites                                   list available PQC algorithms

`join` and `connect` build a `NodeConfig`, load/unlock the identity, construct a
`Node` and a UI via `build_ui`, then run the asyncio event loop. `main()` is the
console-script entry point.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
from typing import List, Optional

from . import config, crypto


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def _add_suite_flags(p: argparse.ArgumentParser) -> None:
    """Add the cipher-suite / nick / passphrase / simple flags shared by run cmds."""
    p.add_argument("--nick", default=None, help="display nickname")
    p.add_argument("--kem", default=None, help="key-encapsulation algorithm")
    p.add_argument("--sig", default=None, help="signature algorithm")
    p.add_argument("--aead", default=None, help="record cipher (AEAD)")
    p.add_argument(
        "--passphrase",
        nargs="?",
        const="",
        default=None,
        help="room pre-shared passphrase (prompted if given empty)",
    )
    p.add_argument(
        "--simple", action="store_true", help="line-based UI instead of the TUI"
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the full argparse parser (all subcommands and flags)."""
    parser = argparse.ArgumentParser(
        prog="pqchat",
        description="Decentralized post-quantum-encrypted LAN chat.",
    )
    parser.add_argument(
        "--version", action="version", version=f"pqchat {_version()}"
    )
    sub = parser.add_subparsers(dest="command", metavar="command")

    # init -------------------------------------------------------------------
    p_init = sub.add_parser("init", help="create a long-term identity")
    p_init.add_argument("--sig", default=None, help="signature algorithm")
    p_init.add_argument("--nick", default=None, help="default nickname")
    p_init.add_argument(
        "--force", action="store_true", help="overwrite an existing identity"
    )

    # join -------------------------------------------------------------------
    p_join = sub.add_parser("join", help="join/host a chat room (mesh)")
    p_join.add_argument("room", help="room name")
    _add_suite_flags(p_join)
    p_join.add_argument(
        "--port", type=int, default=config.DEFAULT_PORT, help="TCP listen port"
    )
    p_join.add_argument(
        "--no-mdns", action="store_true", help="disable LAN auto-discovery"
    )
    p_join.add_argument(
        "--connect",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="manually seed a peer (repeatable)",
    )
    p_join.add_argument(
        "--persist-history",
        action="store_true",
        help="save an encrypted transcript to disk",
    )

    # connect ----------------------------------------------------------------
    p_conn = sub.add_parser("connect", help="direct 1:1 link to one peer")
    p_conn.add_argument("peer", metavar="HOST:PORT", help="peer address to dial")
    _add_suite_flags(p_conn)
    p_conn.add_argument(
        "--port", type=int, default=config.DEFAULT_PORT, help="TCP listen port"
    )
    p_conn.add_argument(
        "--persist-history",
        action="store_true",
        help="save an encrypted transcript to disk",
    )

    # discover ---------------------------------------------------------------
    p_disc = sub.add_parser("discover", help="list PQChat peers on the LAN")
    p_disc.add_argument(
        "--timeout", type=float, default=3.0, help="seconds to browse"
    )

    # id / peers / suites ----------------------------------------------------
    sub.add_parser("id", help="show your identity fingerprint")
    sub.add_parser("peers", help="list pinned known peers")
    sub.add_parser("suites", help="list available PQC algorithms")

    return parser


def _version() -> str:
    from . import __version__

    return __version__


# --------------------------------------------------------------------------- #
# dispatch
# --------------------------------------------------------------------------- #
def main(argv: Optional[List[str]] = None) -> int:
    """Parse arguments and dispatch to the selected subcommand. Returns exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 1

    if args.command == "suites":
        return _cmd_suites()
    if args.command == "id":
        return _cmd_id()
    if args.command == "peers":
        return _cmd_peers()
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "discover":
        return _cmd_discover(args)
    if args.command in ("join", "connect"):
        return _cmd_run(args)

    parser.print_help()
    return 1


# --------------------------------------------------------------------------- #
# read-only subcommands
# --------------------------------------------------------------------------- #
def _cmd_suites() -> int:
    avail = crypto.available()
    print("Available cipher-suite components:")
    print("  KEM  (key establishment): " + ", ".join(avail["kem"]))
    print("  SIG  (identity signature): " + ", ".join(avail["sig"]))
    print("  AEAD (record cipher):      " + ", ".join(avail["aead"]))
    print()
    print(f"  default suite: {crypto.default_suite().id}")
    return 0


def _cmd_id() -> int:
    from . import keystore as KS

    pub_path = config.identity_pub_path()
    if not pub_path.exists():
        print(
            "no identity found — run `pqchat init` to create one.",
            file=sys.stderr,
        )
        return 1
    try:
        ident = KS.load_public_identity(pub_path)
    except Exception as exc:  # noqa: BLE001
        print(f"could not read identity: {exc}", file=sys.stderr)
        return 1
    print(f"fingerprint: {ident.fingerprint}")
    print(f"sig_alg:     {ident.sig_alg}")
    return 0


def _cmd_peers() -> int:
    from . import keystore as KS

    store = KS.KnownPeers(config.known_peers_path())
    peers = store.all()
    if not peers:
        print("no known peers yet.")
        return 0
    print("known peers:")
    for p in peers:
        print(
            f"  {p.get('nickname', '?')}  {p.get('fingerprint', '?')}  "
            f"[{p.get('sig_alg', '?')}]"
        )
    return 0


# --------------------------------------------------------------------------- #
# init
# --------------------------------------------------------------------------- #
def _cmd_init(args: argparse.Namespace) -> int:
    from . import keystore as KS

    key_path = config.identity_key_path()
    pub_path = config.identity_pub_path()

    if KS.identity_exists(key_path) and not args.force:
        print(
            f"identity already exists at {key_path}; use --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    sig_name = args.sig or crypto.DEFAULT_SIG
    try:
        sig_name = crypto.resolve_sig_name(sig_name)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    # Prompt for an optional passphrase (twice). Empty -> unencrypted.
    try:
        pw1 = getpass.getpass("passphrase (empty for no encryption): ")
        pw2 = getpass.getpass("confirm passphrase: ")
    except (EOFError, KeyboardInterrupt):
        print("\naborted.", file=sys.stderr)
        return 1
    if pw1 != pw2:
        print("passphrases do not match.", file=sys.stderr)
        return 1
    passphrase = pw1 if pw1 else None
    if passphrase is None:
        print(
            "WARNING: no passphrase set — the secret key is stored unencrypted "
            "(file is 0600).",
            file=sys.stderr,
        )

    print(f"generating {sig_name} identity (this may take a moment)...")
    ident = KS.generate_identity(sig_name)
    config.ensure_home()
    KS.save_identity(ident, key_path, pub_path, passphrase=passphrase)
    print(f"new identity created: {ident.fingerprint}")
    return 0


# --------------------------------------------------------------------------- #
# join / connect
# --------------------------------------------------------------------------- #
def _resolve_passphrase(flag_value: Optional[str]) -> Optional[str]:
    """Resolve the --passphrase flag: None -> no PSK; "" -> prompt; else literal."""
    if flag_value is None:
        return None
    if flag_value == "":
        return getpass.getpass("room passphrase: ")
    return flag_value


def _load_identity_interactive(key_path):
    """Load the identity, prompting for a passphrase if the key is encrypted."""
    from . import keystore as KS

    enc = "none"
    try:
        doc = json.loads(key_path.read_text(encoding="utf-8"))
        enc = doc.get("enc", "none")
    except Exception:  # noqa: BLE001 - fall back to a load attempt
        enc = "none"

    if enc == "none":
        return KS.load_identity(key_path, passphrase=None)

    # Encrypted: prompt (allow a few retries).
    for _ in range(3):
        pw = getpass.getpass("identity passphrase: ")
        try:
            return KS.load_identity(key_path, passphrase=pw)
        except KS.BadPassphraseError:
            print("wrong passphrase, try again.", file=sys.stderr)
    raise KS.BadPassphraseError("could not unlock identity")


def _cmd_run(args: argparse.Namespace) -> int:
    from . import keystore as KS
    from .config import NodeConfig
    from .node import Node
    from .ui import build_ui

    key_path = config.identity_key_path()
    if not KS.identity_exists(key_path):
        print(
            "no identity found — run `pqchat init` before joining.",
            file=sys.stderr,
        )
        return 1

    try:
        identity = _load_identity_interactive(key_path)
    except KS.BadPassphraseError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\naborted.", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"could not load identity: {exc}", file=sys.stderr)
        return 1

    # Suite selection: default to the identity's signature algorithm so the
    # handshake can use the long-term key as-is.
    kem = args.kem or crypto.DEFAULT_KEM
    sig = args.sig or identity.sig_alg
    aead = args.aead or crypto.DEFAULT_AEAD
    try:
        suite = crypto.CipherSuite.from_names(kem, sig, aead)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if suite.sig_name != identity.sig_alg:
        print(
            f"selected signature '{suite.sig_name}' does not match your identity "
            f"'{identity.sig_alg}'; re-run `pqchat init --sig {suite.sig_name}` "
            "or pick a matching --sig.",
            file=sys.stderr,
        )
        return 1

    nickname = args.nick or _default_nickname()

    try:
        passphrase = _resolve_passphrase(getattr(args, "passphrase", None))
    except (EOFError, KeyboardInterrupt):
        print("\naborted.", file=sys.stderr)
        return 1

    if args.command == "connect":
        room = "direct"
        seed_peers = [args.peer]
        advertise = discover_mdns = False
    else:  # join
        room = args.room
        seed_peers = list(args.connect or [])
        mdns_on = not args.no_mdns
        advertise = discover_mdns = mdns_on

    cfg = NodeConfig(
        nickname=nickname,
        room=room,
        kem=suite.kem_name,
        sig=suite.sig_name,
        aead=suite.aead_name,
        listen_port=args.port,
        advertise_mdns=advertise,
        discover_mdns=discover_mdns,
        seed_peers=seed_peers,
        passphrase=passphrase,
        persist_history=bool(getattr(args, "persist_history", False)),
        simple_ui=bool(getattr(args, "simple", False)),
    )

    known_peers = KS.KnownPeers(config.known_peers_path())
    node = Node(cfg, identity, known_peers)
    ui = build_ui(cfg, node)

    try:
        asyncio.run(ui.run())
    except KeyboardInterrupt:
        return 0
    return 0


def _default_nickname() -> str:
    import getpass as _gp

    try:
        return _gp.getuser()
    except Exception:  # noqa: BLE001
        return "anon"


# --------------------------------------------------------------------------- #
# discover (browse every room)
# --------------------------------------------------------------------------- #
def _cmd_discover(args: argparse.Namespace) -> int:
    import time

    from zeroconf import ServiceBrowser, ServiceStateChange, Zeroconf

    from .discovery import PeerInfo

    found: dict[str, PeerInfo] = {}

    def _prop(info, key: str) -> str:
        raw = (info.properties or {}).get(key.encode("utf-8"))
        if raw is None:
            return ""
        if isinstance(raw, bytes):
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return ""
        return str(raw)

    def _on_change(zeroconf, service_type, name, state_change):
        if state_change is ServiceStateChange.Removed:
            found.pop(name, None)
            return
        try:
            info = zeroconf.get_service_info(service_type, name)
        except Exception:  # noqa: BLE001
            info = None
        if info is None:
            return
        try:
            addresses = list(info.parsed_addresses())
        except Exception:  # noqa: BLE001
            addresses = []
        host = addresses[0] if addresses else ""
        if not host:
            return
        found[name] = PeerInfo(
            instance=name,
            host=host,
            port=int(info.port or 0),
            room=_prop(info, "room"),
            nickname=_prop(info, "nick"),
            fingerprint=_prop(info, "fpr"),
            suite_id=_prop(info, "suite"),
            version=_prop(info, "ver"),
            addresses=addresses,
        )

    zc = Zeroconf()
    try:
        ServiceBrowser(zc, config.SERVICE_TYPE, handlers=[_on_change])
        print(f"browsing for PQChat peers for {args.timeout:.0f}s ...")
        time.sleep(max(0.0, args.timeout))
    except KeyboardInterrupt:
        pass
    finally:
        zc.close()

    if not found:
        print("no PQChat peers found on the LAN.")
        return 0

    print(f"discovered {len(found)} peer(s):")
    for peer in found.values():
        nick = peer.nickname or "?"
        room = peer.room or "?"
        suite_id = peer.suite_id or "?"
        fpr = peer.fingerprint or "?"
        print(f"  {nick}  room={room}  suite={suite_id}")
        print(f"       addr={peer.addr}  fpr={fpr}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
