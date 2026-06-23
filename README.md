# PQChat

**Decentralized, post-quantum end-to-end-encrypted chat for the LAN — from your terminal.**

PQChat is a peer-to-peer command-line chat with no server and no accounts. Peers
discover each other on the local network over mDNS, connect directly in a full
mesh, and every message is end-to-end encrypted with **NIST post-quantum**
algorithms (FIPS 203/204/205) — optionally in **hybrid** mode that combines a
classical elliptic-curve handshake with the post-quantum one.

```
── PQChat ──────────────────────────────────────────────
  room:        dev
  nickname:    alice
  fingerprint: 45A8-4D51-BCF0-A13C-7414-7101-F3DA-D962
  suite:       mlkem768+slhdsa128f+chacha20poly1305
  listening:   port 49555
  type /help for commands, /quit to leave
────────────────────────────────────────────────────────
> [security] first contact with bob: 24E2-01BF-AA…38F-4959 (UNVERIFIED — verify out-of-band)
* bob joined [24E2-01BF-AA…38F-4959]
<bob> hey, this is quantum-safe?
<alice> yep — ML-KEM-768 + SLH-DSA
> _
```

## Why post-quantum

A network eavesdropper can record encrypted traffic today and decrypt it years
later once a cryptographically-relevant quantum computer exists ("harvest now,
decrypt later"). PQChat establishes session keys with **ML-KEM** instead of
classical Diffie-Hellman, so recorded sessions stay confidential against a future
quantum attacker. Identities are authenticated with **SLH-DSA** (hash-based,
extremely conservative) or **ML-DSA** (lattice-based, fast).

## Cryptography

A **cipher suite** is `KEM + SIG + AEAD`. The default is:

```
mlkem768 + slhdsa128f + chacha20poly1305
```

| Role | Default | Other options |
|------|---------|---------------|
| **KEM** (key exchange) | `mlkem768` (ML-KEM-768, FIPS 203) | `mlkem512`, `mlkem1024`, **`x25519mlkem768`** (hybrid: X25519 ⊕ ML-KEM-768) |
| **SIG** (identity) | `slhdsa128f` (SLH-DSA-SHA2-128f, FIPS 205) | `slhdsa128s`, `slhdsa192f`, `slhdsa256f`, `mldsa44`, `mldsa65`, `mldsa87` (ML-DSA, FIPS 204) |
| **AEAD** (messages) | `chacha20poly1305` | `aes256gcm` |

Friendly aliases are accepted too (`ml-kem-768`, `hybrid`, `slh-dsa`, `ml-dsa-65`, …).
Run `pqchat suites` to list everything available.

> The **hybrid** suite `x25519mlkem768` follows the TLS construction: the session
> is secure unless *both* X25519 **and** ML-KEM-768 are broken — belt and braces
> during the PQC transition.

### How a link is secured

1. **Mutual handshake** (4 messages). Each peer sends a *fresh, ephemeral* ML-KEM
   key; both sides encapsulate to each other. The full handshake transcript is
   **signed by each peer's long-term identity key**, which is what defeats a
   man-in-the-middle. Ephemeral keys give **forward secrecy** — a later key
   compromise can't decrypt past sessions.
2. **Optional room passphrase** is mixed into the key schedule as a PSK, so peers
   without it can't complete the handshake. A key-confirmation MAC makes a wrong
   passphrase fail immediately and clearly.
3. **Messages** are sealed with an AEAD under a **per-message ratchet** (a fresh
   key per message), with the transcript hash, a counter and a direction label
   bound into the authenticated data — so records can't be reordered, replayed,
   reflected or forged. Optional length padding blunts size analysis.
4. **Trust on first use.** A peer's identity **fingerprint** (safety number) is
   shown on first contact and pinned; compare it out-of-band (read it aloud, etc.)
   to be sure who you're talking to. Re-connections are recognized automatically.

Group chat is **pairwise fan-out**: each message is encrypted separately for each
peer over its own E2E link. A 1:1 chat is simply a two-node mesh.

## Install

Requires Python 3.10+.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt        # pqcrypto, cryptography, zeroconf, prompt_toolkit
# or: pip install -e .                  # installs the `pqchat` command
```

## Usage

```bash
# 1. Create your long-term identity (prompts for an optional passphrase to
#    encrypt the secret key at rest). Pick your signature algorithm here.
pqchat init                       # default SLH-DSA identity
pqchat init --sig mldsa65         # or an ML-DSA identity

pqchat id                         # show your fingerprint (safety number)

# 2. Join a room — auto-discovers peers on the LAN via mDNS and meshes with them.
pqchat join dev --nick alice

# Use the hybrid KEM, a passphrase-gated room, the line-based UI:
pqchat join dev --kem hybrid --passphrase --simple

# 3. Direct 1:1 to a known address (no discovery):
pqchat connect 192.168.1.50:49555 --nick alice

# See who's advertising on the LAN, or list peers you've pinned:
pqchat discover
pqchat peers

pqchat suites                     # list all KEM/SIG/AEAD options
```

> All peers in a room must use the **same cipher suite**, and your suite's
> signature must match your identity's algorithm (chosen at `init`). PQChat tells
> you clearly if they don't line up — there is **no silent downgrade**.

### In-chat slash commands

```
/help            show commands              /send <path>   send a file to the room
/clear           clear the chat view        /nick <name>   change nickname
/peers           list connected peers       /verify <fpr>  mark a peer verified
/id              show your fingerprint       /quit          leave and exit
```

## Where things are stored

Everything lives under `$PQCHAT_HOME` (default `~/.pqchat`, mode `0700`):

```
identity.key      your signature secret key — scrypt+ChaCha20-Poly1305 encrypted
                  at rest if you set a passphrase (file is 0600 regardless)
identity.pub      your public identity (so `id` works without unlocking the key)
known_peers.json  pinned peer fingerprints (TOFU)
history/<room>.log  optional, encrypted-at-rest transcript (--persist-history)
downloads/        received files
```

## Threat model & limitations

**Protects against:** passive eavesdroppers (now and post-quantum), active
man-in-the-middle and tampering (via signed handshakes + AEAD), message
replay/reorder/forgery, and — with a passphrase — uninvited room members.

**Does not (yet) hide:** *metadata*. Because there's no relay, anyone sniffing
your LAN can still see which addresses talk to each other, when, and roughly how
much (length padding only coarsens sizes). mDNS discovery covers a single subnet;
across subnets, peer with `--connect host:port`.

**Verify fingerprints out-of-band.** Trust-on-first-use means the *first* contact
is only as trustworthy as the network at that moment — compare the safety number
through a second channel for strong assurance.

PQChat is new software; review the code and treat it as defense-in-depth, not a
substitute for an audited messenger for high-stakes use.

## Development

```bash
pip install pytest
python -m pytest -q          # contract tests: handshake, session, files, 2-node E2E
```

The codebase is layered: `crypto` (suite registry) → `protocol` (wire format) →
`keystore` / `handshake` / `ratchet` / `session` → `transport` / `discovery` →
`node` (mesh orchestrator) → `ui` / `cli`.
