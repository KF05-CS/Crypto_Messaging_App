# Crypto Messenger

Two messaging instances that talk over HTTP, authenticate each other with
certificates from a small CA, agree on an AES session key with RSA, and exchange
AES-128-CBC encrypted messages.

AES, RSA and the RSA signatures used for key transport are implemented from
scratch in `AES.py` and `rsa.py`. The `cryptography` package is used only for the
X.509 certificate and CSR file format, which the project description allows.

![Sending from instance A](screenshots/ui_send_a.png)

## What is where

```
AES.py                 AES-128 from scratch: key expansion, rounds, CBC, PKCS#7
rsa.py                 RSA-1024 from scratch: keygen, key transport, sign/verify
messenger.py           verify -> handshake -> encrypt -> deliver (sending side)
instance_server.py     /session, /message, /health (receiving side)
instance_app.py        the desktop window
selftest.py            end-to-end check with no GUI
config/                one file per instance; the only difference between VMs
PKI/ca/                the CA server and the CA key + certificate
PKI/shared/            X.509 / CSR helpers
PKI/instances/         per-instance keys and certificates (generated at runtime)
```

The receiving side never calls the CA, and the CA never carries message traffic.
A message is only sent after the other side's certificate has been verified.

## Prerequisites

Python 3.10 or newer, plus one package:

```
python -m pip install -r PKI/requirements.txt
```

## Quick start on one machine

Three terminals, from this folder:

```
python PKI/ca/ca_server.py
```

```
python instance_app.py instance_a
```

```
python instance_app.py instance_b
```

The first run of each instance generates its own RSA key, builds a CSR, and
enrolls with the CA. Nothing but the CSR and the identity token is sent.

To check everything without opening a window:

```
python selftest.py
```

It starts the CA, enrolls both instances, sends in both directions, and checks
that tampering, unknown identities and missing sessions are refused.

## Running as two VMs

The instances are identical; only `config/<identity>.json` differs.

1. **Switch and addresses.** Put both VMs on a Hyper-V *Internal* switch (or
   VMware/VirtualBox *Host-only*), not the Hyper-V *Default Switch*, whose DHCP
   addresses change on every reboot. Give each VM a static address on the same
   subnet as the host's switch adapter, for example:

   | Machine | Address |
   |---|---|
   | host (CA) | 192.168.50.1 |
   | VM1 (`instance_a`) | 192.168.50.11 |
   | VM2 (`instance_b`) | 192.168.50.12 |

2. **Firewall.** Windows blocks inbound connections by default. On VM1:

   ```powershell
   New-NetFirewallRule -DisplayName "Crypto Messenger A" -Direction Inbound -Protocol TCP -LocalPort 5001 -Action Allow
   ```

   On VM2 use port `5002`. On the host, allow `8080` for the CA.

3. **Clone before enrolling.** Build one VM, shut it down, clone it, then rename
   and re-IP the clone. Cloning *after* an instance has enrolled copies that
   instance's private key and certificate, and the two machines then fight over
   the same identity.

4. **Trusted CA certificate.** The CA writes `PKI/ca/certs/ca_cert.pem` on first
   start. Copy that file into each VM at `PKI/instances/<identity>/certs/ca_cert.pem`,
   or point `ca_cert_source` in the config at wherever you put it. This copy is
   the project's "trusted initial configuration" — it must not be downloaded
   from the CA over the network.

5. **Edit the two config files.** In `config/instance_a.json` and
   `config/instance_b.json`, set `ca_url` to the host address and `peers` to the
   other VM:

   ```json
   "ca_url": "http://192.168.50.1:8080",
   "peers": { "instance_b": "http://192.168.50.12:5002" }
   ```

6. Start the CA on the host, then `python instance_app.py instance_a` on VM1 and
   `python instance_app.py instance_b` on VM2.

The CA binds `0.0.0.0` by default. To keep it local, start it with
`CA_BIND_HOST=127.0.0.1` (and `CA_PORT` to change the port).

## Protocol

| Endpoint | Body | Meaning |
|---|---|---|
| `POST /session` | `{from, session_id, wrapped_key}` | an AES key wrapped with this instance's RSA public key |
| `POST /message` | `{from, session_id, payload}` | an AES-CBC ciphertext |
| `GET /health` | — | reachability and identity |

Sending one message:

1. `GET /cert/<peer>` from the CA.
2. Verify the CA signature, the validity dates, and that the identity in the
   certificate is the peer. On any failure the send is aborted and nothing is
   transmitted.
3. If there is no session yet: generate a random 16-byte key `K0`, wrap it with
   the peer's verified RSA public key, `POST /session`.
4. Encrypt the JSON body `{to, text, ts, msg_id}` with AES-128-CBC. Everything
   meaningful is inside the ciphertext, including the recipient and timestamp.
5. `POST /message`.

The receiver unwraps `K0` with its private key when the session arrives, keeps it
under `(sender, session_id)`, and decrypts with it. A reply reuses the same `K0`,
so it needs no handshake of its own. Keying sessions by `session_id` means both
sides can message each other at the same time without overwriting each other's key.

## What a packet looks like

```
POST /message HTTP/1.1            <- visible
X-...: (routing only)

{"from": "instance_a",
 "session_id": "9f3c7a18d2e4",
 "payload": "584de3a8a4244c06..."}  <- AES-CBC(IV || ciphertext)
```

## Checking it with Wireshark

1. **Capture inside a VM, not on the host.** A capture on the host's adapter does
   not reliably see VM-to-VM traffic: the virtual switch is an L2 switch and
   unicast between two VM ports is not copied to the host port. Install
   Wireshark + Npcap in VM1 or VM2 and capture on its own adapter. (If you keep
   one instance on the host, host capture does work.)
2. Pick a transport filter: `tcp.port == 5002`.
3. Right-click a request, then **Follow → HTTP Stream**. You will see the JSON
   envelope with a wall of hex where the message content should be.
4. Press `Ctrl+F`, search for your message text, and confirm **zero** results.
   That is the point of the demo.
5. Compare byte for byte: the **Copy** button under *Crypto trace & wire data*
   puts the exact ciphertext on the clipboard. Paste it into Wireshark's Find box
   and it matches the value on the wire.

The sender's identity and the session id are visible on the wire. That is
unavoidable with plain HTTP, which the project requires; they are metadata, not
content. The message text, the recipient and the timestamp are not.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `CA unreachable` in the header | `ca_server.py` is not running, or `ca_url` points at the wrong address |
| `cannot reach http://...` when sending | the other instance is not running, or its firewall blocks the port |
| `certificate rejected: bad CA signature` | the instance's trusted copy of `ca_cert.pem` is from a different CA |
| `certificate rejected: ... expired` | a certificate is outside its 30-day window; restart the instance to renew |
| `no address is configured for X` | the identity is not listed under `peers` in the config |
| `no session with this id` | the receiver restarted; the sender re-handshakes automatically once |
| `could not decrypt this message` | the ciphertext was modified, or the key does not match |

## Security notes

Implemented: message confidentiality, peer authenticity through the CA, RSA-based
key transport, private keys that never leave their machine (the CA rejects any
request body containing `PRIVATE KEY`).

Not implemented, and worth saying so in the report:

- **Message integrity.** AES-CBC is not authenticated, so a modified ciphertext is
  only caught by padding validation. Adding an HMAC over `IV || ciphertext`
  would close this.
- **Replay protection.** A captured message could be replayed while the session
  key is still alive.
- **Forward secrecy.** A static RSA key protects the session key.
- **Metadata privacy.** See above.
