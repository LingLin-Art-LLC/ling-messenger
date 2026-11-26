# ling-messenger — P2P end-to-end-encrypted chat core for LingOS

`ling-messenger` is the protocol core behind LingOS's chat app: a **hybrid
classical + post-quantum identity**, a mutually-authenticated session
handshake, and encrypted message framing. `no_std` + `alloc`, real crypto —
the same audited primitives LingOS's in-kernel TLS 1.3 client already
depends on for the classical half (`x25519-dalek`, `chacha20poly1305`,
`ed25519-dalek`, `hkdf`, `sha2`), plus `ml-dsa`/`ml-kem` (FIPS 204/203, both
`#![no_std]` upstream) for the post-quantum half and `sha3` for the hybrid
KEM combiner. It does no I/O — no sockets, no LAN discovery, no UI — that's
the kernel embedder's job (`ling-kernel/src/drivers/messenger.rs`), the same
split `bring-browser` and `horizon-browser` use between engine and embedder.

## What this actually protects, precisely

- **Confidentiality and integrity in transit**, once two peers have each
  added the other as a friend (compared `LingId`s out of band) and
  completed a handshake: messages are ChaCha20-Poly1305-sealed; a network
  attacker who can't forge either party's **hybrid** Ed25519+ML-DSA-87
  signature cannot read, modify, or successfully replay traffic.
- **Forward secrecy per session**: every handshake uses a fresh ephemeral
  **hybrid X25519 + ML-KEM-768** keypair, authenticated (not used directly
  for signing) by the long-term hybrid identity key. Stealing someone's
  long-term signing key lets an attacker impersonate them in *future*
  handshakes; it reveals nothing about any *past* session's traffic key.
- **Mutual authentication**: each side proves possession of the identity
  key already on file in the other's `Roster` — not a key merely claimed on
  the wire. This defeats a MITM even on a hostile LAN, once a friend has
  actually been added correctly.
- **Harvest-now-decrypt-later resistance**: a network attacker recording
  today's ciphertext for later decryption by a future large quantum
  computer gains nothing — the session's traffic key is derived from *both*
  the X25519 DH output and the ML-KEM-768 encapsulated secret (combined via
  SHA3-256, the same X-Wing-style construction `ling-crypto::hybrid`
  uses), so recovering it requires breaking *both* primitives, not just the
  classical one Shor's algorithm targets.
- **Forge resistance under either primitive alone failing**: identity
  signatures are Ed25519 **and** ML-DSA-87, AND-composed (`identity::verify`
  requires both to pass) — an attacker needs to break both schemes to forge
  a signature, not just one.

## What it does not protect (honestly staged)

1. **Trust-on-add is on you.** This crate can't verify a `LingId` belongs
   to the person you think it does — that's what comparing it out of band
   (read aloud, sent over an already-trusted channel) is for. It's the same
   role a Signal safety number or SSH host-key fingerprint plays.
2. **The ratchet is symmetric only.** Every message gets a fresh key off a
   one-way chain (`wire.rs`), so a stolen session state can't read earlier
   messages of that session -- but there is no DH ratchet inside a session
   (Signal's Double Ratchet heals after a compromise; this heals at the next
   handshake).
3. **Late frames: a bounded window, not unlimited.** A frame may arrive up to
   256 ahead of the next expected one, and up to 512 skipped keys are kept for
   late frames; anything older, or already read, is rejected (and nothing is
   committed until a frame authenticates).
4. **No offline delivery or relay.** Friends reach each other directly: LAN
   discovery, or a `lingmsg://` link (`link.rs`) carrying a `host:port`. A
   relay/rendezvous for peers behind NAT doesn't exist yet. The link's check
   catches copy-paste damage, not impersonation -- compare the `LingId`.
5. **No metadata protection.** Who's talking to whom, when, and how much is
   visible to anyone who can observe the traffic; only the content is
   encrypted.
6. **The identity seed is only as safe as its passphrase.** `vault.rs` seals
   it with Argon2id + XChaCha20-Poly1305 (the kernel uses a key from the
   account keyring, so it opens only after sign-in); a weak passphrase is
   still guessable, just expensively.

## Roadmap, honestly staged

1. **TCP transport for the handshake + message frames** (done, in the kernel embedder): the hybrid
   handshake's payloads are too big for one UDP datagram; UDP stays for LAN
   discovery beacons only. This also fixes item 3 above and is what makes
   reaching a friend outside the LAN possible at all.
2. **Remote friend import via a `lingmsg://` bundle** (done: `link.rs`): paste or
   load a friend's hybrid public identity (+ optional `host:port`) instead
   of requiring LAN beacon discovery.
3. **Persisted, encrypted chat history** (done, in the kernel embedder):
   sealed under the account keyring, readable after sign-in.
4. **Per-message ratcheting** (symmetric half done: `wire.rs`; the DH half is still to come): a proper Double-Ratchet-style scheme
   for continuous forward secrecy within a session, not just between them.
5. **Relay/rendezvous delivery** (mid-far): NAT traversal / offline
   delivery for friends who aren't directly reachable — deliberately
   deferred until there's a concrete design for it.
6. **Voice notes and image/video attachments** (far): a native in-kernel
   AC'97 capture driver for voice (no host OS to run `ling-mic`'s `cpal`
   backend under), plus image (PNG/GIF/BMP/SVG) and WebM video attachments.
   This crate's framing already reserves the message `kind` byte for
   exactly this (`wire::KIND_TEXT` is `0`).

Each stage lands with host tests in this repo (`cargo test`, no kernel
required) before it's wired into `ling-kernel`.

---

## The Ling app (`ling/`)

A desktop messenger written in [Ling](https://ling-lang.org), in the same style as `ling-wallet`: a
Discord-style window (contact rail, conversation list, chat, contact/network panel) drawn in the LingStationX
line-art theme. Targets: **Windows** and the **Raspberry Pi 5** (`lingos-rpi`).

```
lingfu run                        # or: ling run ling/main.ling
ling build . --platform win       # dist/windows/ling-messenger-app.exe
ling build . --platform lingos-rpi   # dist/apps-rpi/ling-messenger-app.elf  (Pi 5, aarch64)
```

The Ling app uses the **ling-wallet cryptography stack** through the `lw_*` / `p2p_*` builtins, not the Rust
crate above, so the two are **not wire-compatible**: ML-DSA-87 identity signatures, hybrid X25519 +
ML-KEM-1024 per-message key encapsulation, XChaCha20-Poly1305 sealing, an Argon2id vault, and the LWP-1
transport. The envelope format (`ling/core/proto.ling`) is signed over the recipient, so it cannot be
re-addressed.

### Using it

1. Create an identity (display name + password) and write down the 24-word phrase.
2. Press *Copy contact code*, send it to a friend; paste theirs into *Add contact*. Compare the fingerprint or
   six-group **safety number** out loud, then mark them verified. That comparison is the only trust anchor.
3. **Same network:** *Connect to a peer* and enter the address the other side shows under *Network*
   (default listen port 4848).
4. **Across the internet:** home routers block inbound connections, so both of you connect *out* to the same
   relay. Run `ling run ling/relay.ling` on any machine with a reachable TCP port (a VPS, or a Pi with port
   4848 forwarded), then each person adds `that-host:4848` under *Connect to a peer*. The relay forwards
   envelopes and keeps the latest 400 for 3 days, so a friend who was offline gets them when they reconnect.
   For extra privacy start the app with `--proxy 127.0.0.1:9050` (Tor); it then runs outbound-only.

### Notifications and online status

Two soft two-note chimes: one when a friend messages you, one when a friend comes online. Mute either (or stop
announcing yourself) under *Notifications* in the right-hand panel; the choices are saved in `prefs.txt` in the
data folder. "Online" is a small sealed, signed heartbeat sent to each friend every 45 s while you are connected
(it travels as its own wire kind, so a relay forwards it but never stores or replays it); a friend counts as
online if one arrived in the last 130 s. Turn *Show me as online* off and you send none. A relay still sees
that traffic exists, as with messages. A relay must run this version to forward heartbeats between clients.

### Signed seed list (the built-in first relay)

The app ships `ling/assets/seeds.lmseeds`: a list of relays signed by an offline **seed authority** key. On start the
app verifies the signature against `LM_AUTHORITY_HEX` (compiled in, `ling/core/params.ling`) and dials each relay,
checking that the relay proves possession of the **identity key pinned in the list**. A network attacker, a hijacked
DNS name or a changed IP therefore cannot substitute a relay. The list only bootstraps: friends can still connect
directly with *Connect to a peer*, and the relay stays unable to read anything.

```
ling run ling/tools/seeds.ling authority --key keys/seed-authority.key   # once; keep the key offline, never commit it
ling run ling/tools/seeds.ling identity --data-dir relay-data            # the relay's identity key (made on first run)
ling run ling/tools/seeds.ling sign --authority keys/seed-authority.key --out ling/assets/seeds.lmseeds         host:4848=@relay-data/relay_identity.pub                         # add more host:port=@pub entries for more relays
ling run ling/relay.ling --data-dir relay-data                           # run the relay (TCP 4848 must be reachable)
```

Anyone can run another relay and publish their own signed list for a fork; the authority key decides which relays *this*
build trusts. If you lose the authority key you can no longer change the list without shipping a new build. Use a DNS
name (dynamic DNS) instead of an IP if your address changes; the pinned identity key stays the same.

Flags: `--data-dir`, `--listen ip:port|none`, `--peer host:port` (repeatable), `--proxy ip:port`.

### What the relay can and cannot see

It cannot read, forge or modify messages. It **does** see your IP address, when you are online, message sizes,
and an 8-byte routing tag per recipient (a hash of their key), so a relay operator can tell *that* two
addresses are talking, not *what* they say. Use Tor and a relay you trust if that matters. Delivery is
best-effort: there is no server-side mailbox beyond the relay's short buffer, and no group chats, attachments
or read-state sync yet.

### Tests

```
ling run --interp ling/tests/t_proto.ling    # vault, contact codes, seal/open/verify, tampering, hostile input
ling run --interp ling/tests/t_e2e.ling      # two isolates over a real loopback LWP-1 link
ling run --interp ling/tests/t_relay.ling    # two NAT-style peers through a relay, one joining late
ling run --interp ling/tests/t_seeds.ling    # signed seed list: discovery, wrong pin, tampered/foreign lists (needs keys/)
```
