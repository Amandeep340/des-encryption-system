"""
DES-Based Message Encryption System (PBA 1)
Desktop GUI with three screens:
1. Encrypt
2. Decrypt
3. Security Analysis (Avalanche Effect, Reduced-Key Brute Force, 56-bit Crack Estimator)
"""

from __future__ import annotations

import os
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import des_core

# Color palette (clean slate-navy theme)
BG_APP = "#0f172a"
BG_CARD = "#1e293b"
BG_INPUT = "#0b1220"
FG_TEXT = "#f1f5f9"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
ACCENT_HOVER = "#0ea5e9"
SUCCESS = "#34d399"
WARNING = "#fbbf24"
DANGER = "#f87171"
BORDER = "#334155"


class DesApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("DES-Based Message Encryption & Security Analysis")
        self.geometry("980x720")
        self.minsize(860, 640)
        self.configure(bg=BG_APP)

        self._bf_stop_requested = False
        self._bf_running = False

        self._configure_styles()
        self._build_header()
        self._build_tabs()

    # ------------------------------------------------------------------
    # Styling & Layout
    # ------------------------------------------------------------------
    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background=BG_APP)
        style.configure("Card.TFrame", background=BG_CARD, relief="flat")
        style.configure("TLabel", background=BG_APP, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=BG_CARD, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=BG_CARD, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=BG_APP, foreground=FG_TEXT, font=("Segoe UI", 16, "bold"))
        style.configure("Subtitle.TLabel", background=BG_APP, foreground=FG_MUTED, font=("Segoe UI", 10))
        style.configure("Section.TLabel", background=BG_CARD, foreground=ACCENT, font=("Segoe UI", 11, "bold"))

        style.configure(
            "TNotebook",
            background=BG_APP,
            borderwidth=0,
            tabmargins=[0, 4, 0, 0],
        )
        style.configure(
            "TNotebook.Tab",
            background=BG_CARD,
            foreground=FG_MUTED,
            padding=[18, 9],
            font=("Segoe UI", 10, "bold"),
            borderwidth=0,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", ACCENT), ("active", "#273549")],
            foreground=[("selected", "#0f172a"), ("active", FG_TEXT)],
        )

        style.configure(
            "Accent.TButton",
            background=ACCENT,
            foreground="#0f172a",
            font=("Segoe UI", 10, "bold"),
            padding=[14, 7],
            borderwidth=0,
        )
        style.map(
            "Accent.TButton",
            background=[("active", ACCENT_HOVER), ("disabled", "#334155")],
            foreground=[("disabled", "#64748b")],
        )

        style.configure(
            "Secondary.TButton",
            background="#334155",
            foreground=FG_TEXT,
            font=("Segoe UI", 9, "bold"),
            padding=[12, 6],
            borderwidth=0,
        )
        style.map("Secondary.TButton", background=[("active", "#475569")])

        style.configure(
            "TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_CARD,
            foreground=FG_TEXT,
            arrowcolor=FG_TEXT,
        )
        style.configure(
            "Treeview",
            background=BG_INPUT,
            foreground=FG_TEXT,
            fieldbackground=BG_INPUT,
            rowheight=26,
            font=("Segoe UI", 9),
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background="#273549",
            foreground=ACCENT,
            font=("Segoe UI", 9, "bold"),
            borderwidth=0,
        )
        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=BG_INPUT,
            background=ACCENT,
            borderwidth=0,
        )

    def _make_text(self, parent: tk.Widget, height: int = 5) -> tk.Text:
        txt = tk.Text(
            parent,
            height=height,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=ACCENT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("Consolas", 10),
            wrap="word",
            padx=8,
            pady=6,
        )
        return txt

    def _make_entry(self, parent: tk.Widget, textvariable: tk.StringVar, width: int = 32) -> tk.Entry:
        return tk.Entry(
            parent,
            textvariable=textvariable,
            width=width,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=ACCENT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("Consolas", 10),
        )

    def _build_header(self) -> None:
        hdr = ttk.Frame(self)
        hdr.pack(fill="x", padx=20, pady=(14, 6))
        ttk.Label(hdr, text="DES-Based Message Encryption System", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            hdr,
            text="Encrypt & decrypt messages with FIPS 46-3 DES and explore why 56-bit DES is insecure today.",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(2, 0))

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=(6, 16))

        self.encrypt_tab = ttk.Frame(self.notebook)
        self.decrypt_tab = ttk.Frame(self.notebook)
        self.analysis_tab = ttk.Frame(self.notebook)

        self.notebook.add(self.encrypt_tab, text="  Encrypt  ")
        self.notebook.add(self.decrypt_tab, text="  Decrypt  ")
        self.notebook.add(self.analysis_tab, text="  Security Analysis  ")

        self._build_encrypt_screen()
        self._build_decrypt_screen()
        self._build_analysis_screen()

    # ------------------------------------------------------------------
    # Screen 1: Encrypt
    # ------------------------------------------------------------------
    def _build_encrypt_screen(self) -> None:
        card = ttk.Frame(self.encrypt_tab, style="Card.TFrame", padding=18)
        card.pack(fill="both", expand=True, pady=8)

        ttk.Label(card, text="Message Encryption", style="Section.TLabel").pack(anchor="w", pady=(0, 8))

        ttk.Label(card, text="Plaintext Message:", style="Card.TLabel").pack(anchor="w")
        self.enc_plain = self._make_text(card, height=6)
        self.enc_plain.pack(fill="x", pady=(4, 12))
        self.enc_plain.insert("1.0", "Hello! DES uses a 56-bit key and 64-bit blocks.")

        # Key & Options row
        opts = ttk.Frame(card, style="Card.TFrame")
        opts.pack(fill="x", pady=(0, 12))

        ttk.Label(opts, text="Key:", style="Card.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.enc_key_var = tk.StringVar(value="SecretK1")
        self._make_entry(opts, self.enc_key_var, width=24).grid(row=0, column=1, sticky="w", padx=(0, 10))

        ttk.Label(opts, text="Key Format:", style="Card.TLabel").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.enc_key_fmt = tk.StringVar(value="text")
        ttk.Combobox(opts, textvariable=self.enc_key_fmt, values=["text", "hex"], width=7, state="readonly").grid(
            row=0, column=3, padx=(0, 12)
        )

        ttk.Label(opts, text="Mode:", style="Card.TLabel").grid(row=0, column=4, sticky="w", padx=(0, 6))
        self.enc_mode = tk.StringVar(value="CBC")
        ttk.Combobox(opts, textvariable=self.enc_mode, values=["CBC", "ECB"], width=6, state="readonly").grid(
            row=0, column=5, padx=(0, 12)
        )

        ttk.Label(opts, text="Output:", style="Card.TLabel").grid(row=0, column=6, sticky="w", padx=(0, 6))
        self.enc_out_fmt = tk.StringVar(value="hex")
        ttk.Combobox(opts, textvariable=self.enc_out_fmt, values=["hex", "base64"], width=8, state="readonly").grid(
            row=0, column=7, padx=(0, 12)
        )

        ttk.Button(opts, text="Random 8-Byte Key", style="Secondary.TButton", command=self._gen_random_key).grid(
            row=0, column=8, sticky="e"
        )

        # Action buttons
        btns = ttk.Frame(card, style="Card.TFrame")
        btns.pack(fill="x", pady=(0, 10))
        ttk.Button(btns, text="Encrypt Message", style="Accent.TButton", command=self._on_encrypt).pack(side="left")
        ttk.Button(btns, text="Send to Decrypt Tab", style="Secondary.TButton", command=self._send_to_decrypt).pack(
            side="left", padx=(10, 0)
        )
        ttk.Button(btns, text="Copy Ciphertext", style="Secondary.TButton", command=self._copy_ciphertext).pack(
            side="left", padx=(10, 0)
        )

        self.enc_status = ttk.Label(card, text="Text keys are UTF-8 padded/truncated to 8 bytes (64 bits; 56 effective).", style="Muted.TLabel")
        self.enc_status.pack(anchor="w", pady=(0, 6))

        ttk.Label(card, text="Ciphertext Output:", style="Card.TLabel").pack(anchor="w")
        self.enc_cipher = self._make_text(card, height=7)
        self.enc_cipher.pack(fill="both", expand=True, pady=(4, 0))

    def _gen_random_key(self) -> None:
        self.enc_key_fmt.set("hex")
        self.enc_key_var.set(os.urandom(8).hex())

    def _on_encrypt(self) -> None:
        plaintext = self.enc_plain.get("1.0", "end-1c")
        if not plaintext:
            messagebox.showwarning("Input Required", "Please enter a message to encrypt.")
            return
        try:
            key_bytes = des_core.normalize_key(self.enc_key_var.get(), self.enc_key_fmt.get())
            ct = des_core.encrypt_message(
                plaintext=plaintext,
                key_bytes=key_bytes,
                mode=self.enc_mode.get(),
                output_format=self.enc_out_fmt.get(),
            )
            self.enc_cipher.delete("1.0", "end")
            self.enc_cipher.insert("1.0", ct)
            self.enc_status.configure(
                text=f"Encrypted ({self.enc_mode.get()}, {self.enc_out_fmt.get().upper()}) | 64-bit key hex: {key_bytes.hex()}",
                foreground=SUCCESS,
            )
        except ValueError as exc:
            messagebox.showerror("Encryption Error", str(exc))

    def _send_to_decrypt(self) -> None:
        ct = self.enc_cipher.get("1.0", "end-1c").strip()
        if not ct:
            self._on_encrypt()
            ct = self.enc_cipher.get("1.0", "end-1c").strip()
        if ct:
            self.dec_cipher.delete("1.0", "end")
            self.dec_cipher.insert("1.0", ct)
            self.dec_key_var.set(self.enc_key_var.get())
            self.dec_key_fmt.set(self.enc_key_fmt.get())
            self.dec_mode.set(self.enc_mode.get())
            self.dec_in_fmt.set(self.enc_out_fmt.get())
            self.notebook.select(self.decrypt_tab)

    def _copy_ciphertext(self) -> None:
        ct = self.enc_cipher.get("1.0", "end-1c").strip()
        if ct:
            self.clipboard_clear()
            self.clipboard_append(ct)
            self.enc_status.configure(text="Ciphertext copied to clipboard.", foreground=ACCENT)

    # ------------------------------------------------------------------
    # Screen 2: Decrypt
    # ------------------------------------------------------------------
    def _build_decrypt_screen(self) -> None:
        card = ttk.Frame(self.decrypt_tab, style="Card.TFrame", padding=18)
        card.pack(fill="both", expand=True, pady=8)

        ttk.Label(card, text="Message Decryption", style="Section.TLabel").pack(anchor="w", pady=(0, 8))

        ttk.Label(card, text="Ciphertext Input:", style="Card.TLabel").pack(anchor="w")
        self.dec_cipher = self._make_text(card, height=6)
        self.dec_cipher.pack(fill="x", pady=(4, 12))

        opts = ttk.Frame(card, style="Card.TFrame")
        opts.pack(fill="x", pady=(0, 12))

        ttk.Label(opts, text="Key:", style="Card.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.dec_key_var = tk.StringVar(value="SecretK1")
        self._make_entry(opts, self.dec_key_var, width=24).grid(row=0, column=1, sticky="w", padx=(0, 10))

        ttk.Label(opts, text="Key Format:", style="Card.TLabel").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.dec_key_fmt = tk.StringVar(value="text")
        ttk.Combobox(opts, textvariable=self.dec_key_fmt, values=["text", "hex"], width=7, state="readonly").grid(
            row=0, column=3, padx=(0, 12)
        )

        ttk.Label(opts, text="Mode:", style="Card.TLabel").grid(row=0, column=4, sticky="w", padx=(0, 6))
        self.dec_mode = tk.StringVar(value="CBC")
        ttk.Combobox(opts, textvariable=self.dec_mode, values=["CBC", "ECB"], width=6, state="readonly").grid(
            row=0, column=5, padx=(0, 12)
        )

        ttk.Label(opts, text="Input Format:", style="Card.TLabel").grid(row=0, column=6, sticky="w", padx=(0, 6))
        self.dec_in_fmt = tk.StringVar(value="hex")
        ttk.Combobox(opts, textvariable=self.dec_in_fmt, values=["hex", "base64"], width=8, state="readonly").grid(
            row=0, column=7
        )

        btns = ttk.Frame(card, style="Card.TFrame")
        btns.pack(fill="x", pady=(0, 10))
        ttk.Button(btns, text="Decrypt Message", style="Accent.TButton", command=self._on_decrypt).pack(side="left")
        ttk.Button(btns, text="Clear", style="Secondary.TButton", command=self._clear_decrypt).pack(
            side="left", padx=(10, 0)
        )

        self.dec_status = ttk.Label(card, text="Paste Hex or Base64 ciphertext and provide the matching key and mode.", style="Muted.TLabel")
        self.dec_status.pack(anchor="w", pady=(0, 6))

        ttk.Label(card, text="Decrypted Plaintext:", style="Card.TLabel").pack(anchor="w")
        self.dec_plain = self._make_text(card, height=7)
        self.dec_plain.pack(fill="both", expand=True, pady=(4, 0))

    def _on_decrypt(self) -> None:
        ct = self.dec_cipher.get("1.0", "end-1c").strip()
        if not ct:
            messagebox.showwarning("Input Required", "Please paste ciphertext to decrypt.")
            return
        try:
            key_bytes = des_core.normalize_key(self.dec_key_var.get(), self.dec_key_fmt.get())
            pt = des_core.decrypt_message(
                ciphertext=ct,
                key_bytes=key_bytes,
                mode=self.dec_mode.get(),
                input_format=self.dec_in_fmt.get(),
            )
            self.dec_plain.delete("1.0", "end")
            self.dec_plain.insert("1.0", pt)
            self.dec_status.configure(
                text=f"Decrypted successfully ({self.dec_mode.get()}, {len(pt)} chars).",
                foreground=SUCCESS,
            )
        except ValueError as exc:
            self.dec_status.configure(text=f"Decryption failed: {exc}", foreground=DANGER)
            messagebox.showerror("Decryption Error", str(exc))

    def _clear_decrypt(self) -> None:
        self.dec_cipher.delete("1.0", "end")
        self.dec_plain.delete("1.0", "end")
        self.dec_status.configure(text="Cleared.", foreground=FG_MUTED)

    # ------------------------------------------------------------------
    # Screen 3: Security Analysis
    # ------------------------------------------------------------------
    def _build_analysis_screen(self) -> None:
        # Scrollable container or clean two-card split
        top_card = ttk.Frame(self.analysis_tab, style="Card.TFrame", padding=14)
        top_card.pack(fill="x", pady=(6, 8))

        ttk.Label(top_card, text="1. Avalanche Effect (1-Bit Change Diffusion)", style="Section.TLabel").pack(
            anchor="w", pady=(0, 6)
        )

        av_row = ttk.Frame(top_card, style="Card.TFrame")
        av_row.pack(fill="x", pady=(0, 8))

        ttk.Label(av_row, text="Block (8 chars):", style="Card.TLabel").pack(side="left")
        self.av_pt_var = tk.StringVar(value="TestMsg1")
        self._make_entry(av_row, self.av_pt_var, width=14).pack(side="left", padx=(6, 12))

        ttk.Label(av_row, text="Key:", style="Card.TLabel").pack(side="left")
        self.av_key_var = tk.StringVar(value="SecretK1")
        self._make_entry(av_row, self.av_key_var, width=14).pack(side="left", padx=(6, 12))

        ttk.Button(
            av_row,
            text="Flip 1 Bit in Plaintext",
            style="Accent.TButton",
            command=lambda: self._run_avalanche("plaintext"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            av_row,
            text="Flip 1 Bit in Key",
            style="Secondary.TButton",
            command=lambda: self._run_avalanche("key"),
        ).pack(side="left")

        self.av_summary = ttk.Label(
            top_card,
            text="Click a button above to flip 1 bit and measure how many of the 64 ciphertext bits change.",
            style="Muted.TLabel",
        )
        self.av_summary.pack(anchor="w", pady=(0, 6))

        self.av_canvas = tk.Canvas(top_card, height=115, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER)
        self.av_canvas.pack(fill="x")

        # Bottom card: Reduced-key brute-force + 56-bit estimator
        bot_card = ttk.Frame(self.analysis_tab, style="Card.TFrame", padding=14)
        bot_card.pack(fill="both", expand=True, pady=(0, 4))

        ttk.Label(
            bot_card,
            text="2. Reduced-Key Brute-Force Attack & Full 56-Bit Crack Time Estimator",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        bf_row = ttk.Frame(bot_card, style="Card.TFrame")
        bf_row.pack(fill="x", pady=(0, 8))

        ttk.Label(bf_row, text="Sample Text:", style="Card.TLabel").pack(side="left")
        self.bf_pt_var = tk.StringVar(value="AttackMe")
        self._make_entry(bf_row, self.bf_pt_var, width=14).pack(side="left", padx=(6, 12))

        ttk.Label(bf_row, text="Reduced Key Size:", style="Card.TLabel").pack(side="left")
        self.bf_bits_var = tk.StringVar(value="12")
        ttk.Combobox(
            bf_row,
            textvariable=self.bf_bits_var,
            values=["8", "10", "12", "14", "16"],
            width=5,
            state="readonly",
        ).pack(side="left", padx=(6, 12))

        self.bf_run_btn = ttk.Button(
            bf_row, text="Run Brute-Force Attack", style="Accent.TButton", command=self._start_brute_force
        )
        self.bf_run_btn.pack(side="left", padx=(0, 8))

        self.bf_stop_btn = ttk.Button(
            bf_row, text="Stop", style="Secondary.TButton", command=self._stop_brute_force, state="disabled"
        )
        self.bf_stop_btn.pack(side="left")

        self.bf_progress = ttk.Progressbar(bot_card, mode="determinate", maximum=100)
        self.bf_progress.pack(fill="x", pady=(0, 6))

        self.bf_status = ttk.Label(
            bot_card,
            text="A reduced key fixes (56 - N) bits so we can brute-force 2^N keys live and measure keys/sec.",
            style="Muted.TLabel",
        )
        self.bf_status.pack(anchor="w", pady=(0, 8))

        # Estimation Table
        cols = ("scenario", "rate", "avg_time", "max_time")
        self.est_tree = ttk.Treeview(bot_card, columns=cols, show="headings", height=4)
        self.est_tree.heading("scenario", text="Hardware Scenario (56-bit DES = 7.21 × 10^16 keys)")
        self.est_tree.heading("rate", text="Speed (keys/sec)")
        self.est_tree.heading("avg_time", text="Average Time (2^55)")
        self.est_tree.heading("max_time", text="Worst-Case Time (2^56)")
        self.est_tree.column("scenario", width=320, anchor="w")
        self.est_tree.column("rate", width=150, anchor="e")
        self.est_tree.column("avg_time", width=180, anchor="e")
        self.est_tree.column("max_time", width=180, anchor="e")
        self.est_tree.pack(fill="both", expand=True)

        self._populate_estimates(measured_rate=25_000.0)
        self._run_avalanche("plaintext")

    def _run_avalanche(self, target: str) -> None:
        try:
            key_bytes = des_core.normalize_key(self.av_key_var.get(), "text")
            res = des_core.measure_avalanche(self.av_pt_var.get(), key_bytes, target=target, bit_index=0)
        except ValueError as exc:
            messagebox.showerror("Avalanche Error", str(exc))
            return

        self.av_summary.configure(
            text=(
                f"Flipped 1 bit in {target.upper()} | "
                f"Original CT: {res.original_ct_hex}  vs  Modified CT: {res.modified_ct_hex}  |  "
                f"Diff: {res.bits_changed}/{res.total_bits} bits ({res.percent_changed:.2f}%)"
            ),
            foreground=SUCCESS if res.bits_changed >= 24 else WARNING,
        )
        self._draw_avalanche_bars(res.round_diffs)

    def _draw_avalanche_bars(self, round_diffs: list[int]) -> None:
        c = self.av_canvas
        c.delete("all")
        c.update_idletasks()
        w = max(c.winfo_width(), 760)
        h = 115

        pad_l, pad_r, pad_t, pad_b = 36, 16, 18, 22
        plot_w = w - pad_l - pad_r
        plot_h = h - pad_t - pad_b
        bar_step = plot_w / 16
        bar_w = max(bar_step * 0.62, 10)

        # 50% reference line (32 / 64 bits)
        mid_y = pad_t + plot_h * (1 - 32 / 64)
        c.create_line(pad_l, mid_y, w - pad_r, mid_y, fill="#475569", dash=(4, 3))
        c.create_text(pad_l - 4, mid_y, text="32", fill=FG_MUTED, anchor="e", font=("Segoe UI", 8))
        c.create_text(w - pad_r, mid_y - 7, text="Ideal 50% (32 bits)", fill=FG_MUTED, anchor="e", font=("Segoe UI", 8))

        for i, diff in enumerate(round_diffs):
            x0 = pad_l + i * bar_step + (bar_step - bar_w) / 2
            x1 = x0 + bar_w
            bar_h = (diff / 64) * plot_h
            y0 = pad_t + plot_h - bar_h
            y1 = pad_t + plot_h
            color = ACCENT if diff >= 24 else WARNING
            c.create_rectangle(x0, y0, x1, y1, fill=color, outline="")
            c.create_text((x0 + x1) / 2, y0 - 7, text=str(diff), fill=FG_TEXT, font=("Segoe UI", 8))
            c.create_text((x0 + x1) / 2, y1 + 10, text=f"R{i+1}", fill=FG_MUTED, font=("Segoe UI", 8))

    def _populate_estimates(self, measured_rate: float) -> None:
        for item in self.est_tree.get_children():
            self.est_tree.delete(item)
        for label, rate, avg_t, max_t in des_core.estimate_full_56bit_times(measured_rate):
            self.est_tree.insert("", "end", values=(label, f"{rate:,.0f}", avg_t, max_t))

    def _start_brute_force(self) -> None:
        if self._bf_running:
            return
        pt = self.bf_pt_var.get()
        if not pt:
            messagebox.showwarning("Input Required", "Please enter sample text.")
            return
        bit_width = int(self.bf_bits_var.get())

        self._bf_running = True
        self._bf_stop_requested = False
        self.bf_run_btn.configure(state="disabled")
        self.bf_stop_btn.configure(state="normal")
        self.bf_progress["value"] = 0
        self.bf_status.configure(text=f"Searching up to {1 << bit_width:,} keys...", foreground=ACCENT)

        def progress_cb(attempts: int, total: int) -> None:
            pct = (attempts / total) * 100.0
            self.after(0, lambda: self.bf_progress.configure(value=pct))

        def worker() -> None:
            res = des_core.run_reduced_brute_force(
                sample_plaintext=pt,
                bit_width=bit_width,
                progress_cb=progress_cb,
                stop_flag=lambda: self._bf_stop_requested,
            )
            self.after(0, lambda: self._on_brute_force_done(res))

        threading.Thread(target=worker, daemon=True).start()

    def _stop_brute_force(self) -> None:
        self._bf_stop_requested = True

    def _on_brute_force_done(self, res: des_core.BruteForceResult) -> None:
        self._bf_running = False
        self.bf_run_btn.configure(state="normal")
        self.bf_stop_btn.configure(state="disabled")
        self.bf_progress["value"] = (res.attempts / res.total_keyspace) * 100.0

        if res.found:
            self.bf_status.configure(
                text=(
                    f"CRACKED in {res.attempts:,}/{res.total_keyspace:,} attempts "
                    f"({res.elapsed_seconds:.3f}s @ {res.keys_per_second:,.0f} keys/s) | "
                    f"Key: {res.recovered_key_hex} | Plaintext: '{res.recovered_plaintext}'"
                ),
                foreground=SUCCESS,
            )
        else:
            self.bf_status.configure(
                text=f"Stopped after {res.attempts:,} attempts ({res.keys_per_second:,.0f} keys/s).",
                foreground=WARNING,
            )
        self._populate_estimates(res.keys_per_second)


def main() -> None:
    app = DesApp()
    app.mainloop()


if __name__ == "__main__":
    main()
