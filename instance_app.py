"""Desktop app for one messaging instance.

    python instance_app.py instance_a
    python instance_app.py instance_b

The window is the same on both machines; only the identity in the header and
the config file differ. All crypto work happens in messenger.py and
instance_server.py -- this file is layout, wiring, and display.
"""

import json
import os
import queue
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "PKI", "shared"))
sys.path.insert(0, os.path.join(HERE, "PKI", "instances"))

import tkinter as tk
from tkinter import ttk

import cert_utils
import client_cert_manager
import instance_server
import messenger

# ---------- palette ----------
PANEL = "#f6f8fa"
TEXT = "#1f2328"
MUTED = "#656d76"
GREEN = "#1a7f37"
RED = "#cf222e"
WHITE = "#ffffff"


def resolve(path):
    """Config paths are relative to the project root."""
    if os.path.isabs(path):
        return path
    return os.path.join(HERE, path)


def load_config(identity):
    path = os.path.join(HERE, "config", identity + ".json")
    if not os.path.exists(path):
        raise RuntimeError("no config file at " + path)
    with open(path, "r", encoding="utf-8") as handle:
        config = json.load(handle)
    if config.get("identity") != identity:
        raise RuntimeError(path + " is for " + str(config.get("identity")) + ", not " + identity)
    return config


def bootstrap(config):
    """Trust the CA, make the key pair, enroll or renew. Existing helpers do this."""
    source = resolve(config.get("ca_cert_source", "PKI/ca/certs/ca_cert.pem"))
    client_cert_manager.configure(config.get("ca_url"), source)
    client_cert_manager.setup(config["identity"], config["token"])


def stamp(iso_text):
    """'2026-12-07T18:02:07' -> '18:02' (fall back to now)."""
    if isinstance(iso_text, str) and "T" in iso_text:
        part = iso_text.split("T", 1)[1]
        if len(part) >= 5:
            return part[:5]
    return time.strftime("%H:%M")


class App(tk.Tk):
    def __init__(self, config, server, certificate):
        super().__init__()

        self.config_data = config
        self.identity = config["identity"]
        self.server = server
        self.certificate = certificate
        self.peers = dict(config.get("peers") or {})

        self.events = queue.Queue()   # worker threads -> UI thread
        self.history = {}             # peer -> list of {kind, text, ts}
        self.unread = {}              # peer -> count
        self.verified = set()         # peers whose certificate we checked
        self.current_peer = None
        self.trace_rows = {}          # step number -> treeview iid
        self.sending = False

        self.messenger = messenger.Messenger(
            self.identity, self.peers, server, client_cert_manager.fetch_peer_key
        )

        self.title("Crypto Messenger \u2014 " + self.identity)
        self.geometry("900x640")
        self.minsize(760, 560)
        self.configure(bg=WHITE)

        self._build()
        self.populate_contacts()
        self._render()
        self.set_certificate_status()
        self.after(120, self._pump)
        self.after(200, self._probe_ca)
        self.msg.focus_set()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ---------- layout ----------

    def _build(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        # header
        header = tk.Frame(self, bg=PANEL)
        header.grid(row=0, column=0, sticky="ew")
        tk.Label(header, text="Crypto Messenger", bg=PANEL, fg=TEXT,
                 font=("Segoe UI", 11, "bold")).pack(side="left", padx=12, pady=9)
        self.ca_badge = tk.Label(header, text="CA: checking\u2026", bg=PANEL, fg=MUTED,
                                 font=("Segoe UI", 9))
        self.ca_badge.pack(side="right", padx=(0, 12))
        self.cert_badge = tk.Label(header, text="", bg=PANEL, fg=MUTED, font=("Segoe UI", 9))
        self.cert_badge.pack(side="right", padx=12)
        tk.Label(header, text=self.identity, bg=PANEL, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(side="right")

        # banner (hidden until something goes wrong)
        self.banner = tk.Label(self, text="", bg=RED, fg=WHITE, anchor="w",
                               padx=12, pady=6, font=("Segoe UI", 9))
        self.banner.grid(row=1, column=0, sticky="ew")
        self.banner.grid_remove()

        # body: contacts | transcript
        body = tk.Frame(self, bg=WHITE)
        body.grid(row=2, column=0, sticky="nsew")
        body.columnconfigure(0, minsize=232, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        left = tk.Frame(body, bg=PANEL, width=232)
        left.grid(row=0, column=0, sticky="nsew")
        left.grid_propagate(False)
        tk.Label(left, text="Contacts", bg=PANEL, fg=MUTED, anchor="w", padx=10, pady=6,
                 font=("Segoe UI", 9, "bold")).pack(fill="x")
        self.contacts = ttk.Treeview(left, columns=("peer", "status"), show="headings",
                                     selectmode="browse", height=14)
        self.contacts.heading("peer", text="ID", anchor="w")
        self.contacts.heading("status", text="Status", anchor="w")
        self.contacts.column("peer", width=118, anchor="w", stretch=True)
        self.contacts.column("status", width=104, anchor="w", stretch=True)
        self.contacts.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.contacts.bind("<<TreeviewSelect>>", self.on_contact_selected)

        right = tk.Frame(body, bg=WHITE)
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)

        self.conv_label = tk.Label(right, text="Conversation", bg=WHITE, fg=TEXT, anchor="w",
                                   padx=12, pady=8, font=("Segoe UI", 10, "bold"))
        self.conv_label.grid(row=0, column=0, sticky="ew")

        self.transcript = tk.Text(right, wrap="word", state="disabled", bd=0, bg=WHITE,
                                  fg=TEXT, padx=14, pady=6, font=("Segoe UI", 10),
                                  cursor="arrow")
        self.transcript.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(right, command=self.transcript.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.transcript.configure(yscrollcommand=scroll.set)
        self.transcript.tag_configure("meta", foreground=MUTED, font=("Segoe UI", 8))
        self.transcript.tag_configure("me", foreground=TEXT, lmargin1=18, lmargin2=18)
        self.transcript.tag_configure("peer", foreground=TEXT, lmargin1=18, lmargin2=18)
        self.transcript.tag_configure("sys", foreground=MUTED, font=("Segoe UI", 9))
        self.transcript.tag_configure("err", foreground=RED)

        # composer
        composer = tk.Frame(self, bg=PANEL)
        composer.grid(row=3, column=0, sticky="ew")
        composer.columnconfigure(2, weight=1)

        tk.Label(composer, text="To", bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).grid(
            row=0, column=0, sticky="w", padx=(12, 8), pady=(8, 4))
        self.to_var = tk.StringVar()
        self.to_box = ttk.Combobox(composer, textvariable=self.to_var, width=26,
                                   values=list(self.peers.keys()))
        self.to_box.grid(row=0, column=1, sticky="w", pady=(8, 4))
        self.to_box.bind("<<ComboboxSelected>>", self.on_to_changed)

        self.send_button = ttk.Button(composer, text="Send", command=self.on_send)
        self.send_button.grid(row=0, column=3, rowspan=2, sticky="ns", padx=12, pady=8)

        tk.Label(composer, text="Message", bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).grid(
            row=1, column=0, sticky="nw", padx=(12, 8), pady=(0, 10))
        self.msg = tk.Text(composer, height=3, wrap="word", font=("Segoe UI", 10),
                           bd=1, relief="solid", highlightthickness=0)
        self.msg.grid(row=1, column=1, columnspan=2, sticky="ew", pady=(0, 10))
        self.msg.bind("<Return>", self.on_return)

        # trace + wire data
        trace_frame = ttk.LabelFrame(self, text="Crypto trace & wire data", padding=8)
        trace_frame.grid(row=4, column=0, sticky="ew", padx=12, pady=(0, 12))
        trace_frame.columnconfigure(0, weight=1)

        self.trace = ttk.Treeview(trace_frame, columns=("step", "detail", "result"),
                                  show="headings", height=5)
        self.trace.heading("step", text="#", anchor="w")
        self.trace.heading("detail", text="step", anchor="w")
        self.trace.heading("result", text="result", anchor="w")
        self.trace.column("step", width=34, anchor="w", stretch=False)
        self.trace.column("detail", width=430, anchor="w", stretch=True)
        self.trace.column("result", width=90, anchor="w", stretch=False)
        self.trace.grid(row=0, column=0, sticky="ew")

        hex_row = tk.Frame(trace_frame)
        hex_row.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        tk.Label(hex_row, text="last sent (hex)", fg=MUTED,
                 font=("Segoe UI", 9)).pack(side="left")
        self.hex_var = tk.StringVar()
        entry = tk.Entry(hex_row, textvariable=self.hex_var, state="readonly",
                         font=("Consolas", 9), bd=1, relief="solid")
        entry.pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(hex_row, text="Copy", width=8,
                   command=self.copy_hex).pack(side="left")

    # ---------- contacts ----------

    def populate_contacts(self):
        for peer in self.peers:
            if not self.contacts.exists(peer):
                self.contacts.insert("", "end", iid=peer, values=(peer, "unknown"))
        if self.peers:
            first = next(iter(self.peers))
            self.contacts.selection_set(first)
            self.select_peer(first)

    def refresh_contacts(self):
        for peer in self.peers:
            if not self.contacts.exists(peer):
                continue
            if peer in self.unread:
                status = "\u25cf " + str(self.unread[peer]) + " new"
            elif peer in self.verified:
                status = "verified"
            else:
                status = "not checked"
            self.contacts.item(peer, values=(peer, status))

    def on_contact_selected(self, _event=None):
        selection = self.contacts.selection()
        if selection:
            self.select_peer(selection[0])

    def on_to_changed(self, _event=None):
        peer = self.to_var.get().strip()
        if peer in self.peers and peer != self.current_peer:
            self.contacts.selection_set(peer)
            self.select_peer(peer)

    def select_peer(self, peer):
        self.current_peer = peer
        self.to_var.set(peer)
        self.conv_label.configure(text="Conversation with  " + peer)
        self.unread.pop(peer, None)
        self.refresh_contacts()
        self._render()

    # ---------- transcript ----------

    def add_history(self, peer, kind, text, ts):
        self.history.setdefault(peer, []).append({"kind": kind, "text": text, "ts": ts})

    def _render(self):
        self.transcript.configure(state="normal")
        self.transcript.delete("1.0", "end")

        if self.current_peer is None:
            self.transcript.insert("end", "Select a contact, or type an ID in the To box.\n", "sys")
        else:
            entries = self.history.get(self.current_peer, [])
            if not entries:
                self.transcript.insert("end", "No messages yet.\n", "sys")
            for entry in entries:
                when = stamp(entry["ts"])
                if entry["kind"] == "me":
                    self.transcript.insert("end", "[%s]  me \u2192 %s\n" % (when, self.current_peer), "meta")
                    self.transcript.insert("end", entry["text"] + "\n\n", "me")
                elif entry["kind"] == "peer":
                    self.transcript.insert("end", "[%s]  %s \u2192 me\n" % (when, self.current_peer), "meta")
                    self.transcript.insert("end", entry["text"] + "\n\n", "peer")
                else:
                    self.transcript.insert("end", entry["text"] + "\n", "sys")

        self.transcript.configure(state="disabled")
        self.transcript.see("end")

    # ---------- header badges ----------

    def set_certificate_status(self):
        try:
            current = cert_utils.cert_is_current(self.certificate)
        except Exception:
            current = False
        if current:
            self.cert_badge.configure(text="\u25cf cert valid", fg=GREEN)
        else:
            self.cert_badge.configure(text="\u25cf cert expired", fg=RED)

    def _probe_ca(self):
        def work():
            try:
                client_cert_manager.fetch_peer_key(self.identity, self.identity)
                self.events.put(("ca", True))
            except Exception:
                self.events.put(("ca", False))

        threading.Thread(target=work, daemon=True).start()

    # ---------- sending ----------

    def on_return(self, event):
        if event.state & 0x0001:  # Shift held: newline
            return None
        self.on_send()
        return "break"

    def on_send(self):
        if self.sending:
            return
        peer = self.to_var.get().strip()
        text = self.msg.get("1.0", "end").strip()

        if not peer:
            self.flash("Type the ID of the instance you want to talk to.")
            return
        if not text:
            self.flash("Type a message first.")
            return
        if peer not in self.peers:
            self.flash("No address is configured for \u201c" + peer + "\u201d. Add it under peers in the config file.")
            return

        self.hide_banner()
        self.sending = True
        self.send_button.configure(state="disabled")
        self.msg.delete("1.0", "end")
        self.clear_trace()
        threading.Thread(target=self._send_worker, args=(peer, text), daemon=True).start()

    def _send_worker(self, peer, text):
        try:
            payload = self.messenger.send(
                peer, text, step=lambda number, detail, result: self.events.put(
                    ("step", number, detail, result))
            )
            self.events.put(("sent", peer, text, payload))
        except Exception as err:
            self.events.put(("error", str(err)))
        finally:
            self.events.put(("idle",))

    # ---------- trace ----------

    def clear_trace(self):
        for item in self.trace.get_children():
            self.trace.delete(item)
        self.trace_rows = {}

    def set_step(self, number, detail, result):
        if number in self.trace_rows:
            self.trace.item(self.trace_rows[number], values=(number, detail, result))
        else:
            item = self.trace.insert("", "end", values=(number, detail, result))
            self.trace_rows[number] = item

    # ---------- banner ----------

    def flash(self, message):
        self.banner.configure(text=message)
        self.banner.grid()
        self.after(7000, self.hide_banner)

    def hide_banner(self):
        self.banner.grid_remove()

    # ---------- clipboard ----------

    def copy_hex(self):
        value = self.hex_var.get()
        if not value:
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        self.flash("Ciphertext copied. Paste it into Wireshark's Find box.")

    # ---------- pump ----------

    def _pump(self):
        self.messenger.sync_sessions()

        for incoming in self.messenger.take_incoming():
            peer = incoming.get("from", "?")
            self.add_history(peer, "peer", incoming.get("text", ""), incoming.get("ts", ""))
            if peer == self.current_peer:
                self._render()
            else:
                self.unread[peer] = self.unread.get(peer, 0) + 1
            self.refresh_contacts()

        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            kind = event[0]

            if kind == "step":
                self.set_step(event[1], event[2], event[3])
            elif kind == "sent":
                _, peer, text, payload = event
                self.verified.add(peer)
                self.add_history(peer, "me", text, time.strftime("%Y-%m-%dT%H:%M:%S"))
                self.hex_var.set(payload)
                if peer == self.current_peer:
                    self._render()
                self.refresh_contacts()
            elif kind == "error":
                self.flash(event[1])
                self.set_step("!", "send failed", event[1][:40])
            elif kind == "idle":
                self.sending = False
                self.send_button.configure(state="normal")
            elif kind == "ca":
                if event[1]:
                    self.ca_badge.configure(text="CA \u25cf reachable", fg=GREEN)
                else:
                    self.ca_badge.configure(text="CA \u25cf unreachable", fg=RED)

        self.after(120, self._pump)

    # ---------- close ----------

    def on_close(self):
        try:
            self.server.stop()
        except Exception:
            pass
        self.destroy()


def main():
    if len(sys.argv) < 2:
        print("usage: python instance_app.py <identity>")
        print("example: python instance_app.py instance_a")
        return 1

    identity = sys.argv[1]

    try:
        config = load_config(identity)
    except RuntimeError as err:
        print("Error:", err)
        return 1

    print("starting", identity)
    try:
        bootstrap(config)
    except Exception as err:
        print("Error: could not set up this instance:", err)
        print("Is ca_server.py running at", config.get("ca_url"), "?")
        return 1

    private_key = cert_utils.load_private_key(client_cert_manager.key_path(identity))
    certificate = cert_utils.load_cert(client_cert_manager.cert_path(identity))

    server = instance_server.InstanceServer(
        identity,
        config.get("bind_host", "0.0.0.0"),
        int(config.get("bind_port", 5001)),
        private_key,
        client_cert_manager.fetch_peer_key,
    )
    server.start()
    print("listening on", config.get("bind_host"), "port", server.port)

    app = App(config, server, certificate)
    try:
        app.mainloop()
    finally:
        server.stop()
        print(identity, "stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
