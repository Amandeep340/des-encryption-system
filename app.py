"""
DES-Based Message Encryption System (PBA 1)
Professional, user-friendly desktop GUI with three screens:
1. Encrypt
2. Decrypt
3. Security Analysis
"""

from __future__ import annotations

import ctypes
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import des_core

# Enable sharp rendering on high-DPI Windows displays
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

# Refined light-slate professional palette
BG_APP = "#f1f5f9"
BG_CARD = "#ffffff"
BG_SUBTLE = "#f8fafc"
FG_TEXT = "#0f172a"
FG_MUTED = "#64748b"
ACCENT = "#2563eb"
ACCENT_HOVER = "#1d4ed8"
SUCCESS = "#059669"
DANGER = "#dc2626"
BORDER = "#e2e8f0"
BORDER_FOCUS = "#2563eb"


class DesApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("DES Message Encryption & Security Analysis")
        self.geometry("880x700")
        self.minsize(760, 640)
        self.configure(bg=BG_APP)

        self._bf_running = False
        self._bf_stop = False
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._configure_styles()
        self._build_header()
        self._build_tabs()
        self._build_footer()

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background=BG_APP)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("Subtle.TFrame", background=BG_SUBTLE)

        style.configure("TLabel", background=BG_APP, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=BG_CARD, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Subtle.TLabel", background=BG_SUBTLE, foreground=FG_TEXT, font=("Segoe UI", 9))
        style.configure("Muted.TLabel", background=BG_CARD, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=BG_APP, foreground=FG_TEXT, font=("Segoe UI", 16, "bold"))
        style.configure("Subtitle.TLabel", background=BG_APP, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.configure("Heading.TLabel", background=BG_CARD, foreground=FG_TEXT, font=("Segoe UI", 11, "bold"))
        style.configure("Mono.TLabel", background=BG_SUBTLE, foreground=FG_TEXT, font=("Consolas", 9))

        style.configure("TCheckbutton", background=BG_CARD, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.map("TCheckbutton", background=[("active", BG_CARD)])

        style.configure("TNotebook", background=BG_APP, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#e2e8f0",
            foreground=FG_MUTED,
            padding=[20, 9],
            font=("Segoe UI", 10, "bold"),
            borderwidth=0,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG_CARD), ("active", "#cbd5e1")],
            foreground=[("selected", ACCENT), ("active", FG_TEXT)],
        )

        style.configure(
            "Primary.TButton",
            background=ACCENT,
            foreground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padding=[16, 8],
            borderwidth=0,
        )
        style.map(
            "Primary.TButton",
            background=[("active", ACCENT_HOVER), ("disabled", "#94a3b8")],
        )

        style.configure(
            "Secondary.TButton",
            background="#e2e8f0",
            foreground=FG_TEXT,
            font=("Segoe UI", 9, "bold"),
            padding=[12, 7],
            borderwidth=0,
        )
        style.map("Secondary.TButton", background=[("active", "#cbd5e1"), ("disabled", "#f1f5f9")])

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor="#e2e8f0",
            background=ACCENT,
            borderwidth=0,
            thickness=8,
        )

    def _make_card(self, parent: tk.Widget) -> tk.Frame:
        return tk.Frame(
            parent,
            bg=BG_CARD,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=24,
            pady=20,
        )

    def _make_text(self, parent: tk.Widget, height: int = 5, mono: bool = False) -> tk.Text:
        font = ("Consolas", 10) if mono else ("Segoe UI", 10)
        return tk.Text(
            parent,
            height=height,
            bg=BG_SUBTLE,
            fg=FG_TEXT,
            insertbackground=ACCENT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=BORDER_FOCUS,
            font=font,
            wrap="word",
            padx=10,
            pady=8,
        )

    def _make_entry(
        self,
        parent: tk.Widget,
        textvariable: tk.StringVar,
        width: int = 26,
        show: str = "",
    ) -> tk.Entry:
        return tk.Entry(
            parent,
            textvariable=textvariable,
            width=width,
            show=show,
            bg=BG_SUBTLE,
            fg=FG_TEXT,
            insertbackground=ACCENT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=BORDER_FOCUS,
            font=("Consolas", 10),
        )

    def _build_header(self) -> None:
        hdr = ttk.Frame(self)
        hdr.pack(fill="x", padx=24, pady=(16, 6))
        ttk.Label(hdr, text="DES Message Encryption", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            hdr,
            text="Encrypt & decrypt messages with DES and evaluate its 56-bit security.",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(2, 0))

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=24, pady=(4, 8))

        self.encrypt_tab = ttk.Frame(self.notebook)
        self.decrypt_tab = ttk.Frame(self.notebook)
        self.analysis_tab = ttk.Frame(self.notebook)

        self.notebook.add(self.encrypt_tab, text="  Encrypt  ")
        self.notebook.add(self.decrypt_tab, text="  Decrypt  ")
        self.notebook.add(self.analysis_tab, text="  Security Analysis  ")

        self._build_encrypt_screen()
        self._build_decrypt_screen()
        self._build_analysis_screen()

    def _build_footer(self) -> None:
        ftr = ttk.Frame(self)
        ftr.pack(fill="x", padx=24, pady=(0, 12))
        self.footer_lbl = ttk.Label(
            ftr,
            text="Ready  |  Algorithm: DES (56-bit effective key, 64-bit block)",
            style="Subtitle.TLabel",
        )
        self.footer_lbl.pack(anchor="w")

    # ------------------------------------------------------------------
    # Screen 1: Encrypt
    # ------------------------------------------------------------------
    def _build_encrypt_screen(self) -> None:
        card = self._make_card(self.encrypt_tab)
        card.pack(fill="both", expand=True)

        ttk.Label(card, text="Plaintext Message", style="Heading.TLabel").pack(anchor="w")
        self.enc_plain = self._make_text(card, height=5, mono=False)
        self.enc_plain.pack(fill="x", pady=(6, 14))
        self.enc_plain.insert("1.0", "Hello, this is a secret message!")

        key_row = ttk.Frame(card, style="Card.TFrame")
        key_row.pack(fill="x", pady=(0, 10))

        ttk.Label(key_row, text="Secret Key:", style="Card.TLabel").pack(side="left")
        self.enc_key_var = tk.StringVar(value="MyKey123")
        self.enc_key_entry = self._make_entry(key_row, self.enc_key_var, width=24, show="•")
        self.enc_key_entry.pack(side="left", padx=(8, 10))

        self.enc_show_key = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            key_row,
            text="Show key",
            variable=self.enc_show_key,
            command=lambda: self.enc_key_entry.configure(show="" if self.enc_show_key.get() else "•"),
        ).pack(side="left")

        btn_row = ttk.Frame(card, style="Card.TFrame")
        btn_row.pack(fill="x", pady=(0, 16))
        ttk.Button(btn_row, text="Encrypt", style="Primary.TButton", command=self._on_encrypt).pack(side="left")
        ttk.Button(btn_row, text="Copy Ciphertext", style="Secondary.TButton", command=self._copy_ciphertext).pack(
            side="left", padx=(8, 0)
        )
        ttk.Button(
            btn_row,
            text="Send to Decrypt →",
            style="Secondary.TButton",
            command=self._send_to_decrypt,
        ).pack(side="left", padx=(8, 0))

        ttk.Label(card, text="Encrypted Ciphertext", style="Heading.TLabel").pack(anchor="w")
        self.enc_cipher = self._make_text(card, height=5, mono=True)
        self.enc_cipher.pack(fill="both", expand=True, pady=(6, 8))

        self.enc_status = ttk.Label(card, text="", style="Muted.TLabel")
        self.enc_status.pack(anchor="w")

    def _on_encrypt(self) -> None:
        plaintext = self.enc_plain.get("1.0", "end-1c")
        if not plaintext.strip():
            messagebox.showwarning("Message Required", "Please type a message to encrypt.")
            return
        try:
            key_bytes = des_core.normalize_key(self.enc_key_var.get(), "text")
            ct = des_core.encrypt_message(plaintext, key_bytes, mode="CBC", output_format="hex")
            self.enc_cipher.delete("1.0", "end")
            self.enc_cipher.insert("1.0", ct)
            self.enc_status.configure(
                text=f"Encrypted {len(plaintext)} characters into {len(ct) // 2} bytes.",
                foreground=SUCCESS,
            )
            self.footer_lbl.configure(text="Message encrypted with DES-CBC.")
        except ValueError as exc:
            messagebox.showerror("Encryption Error", str(exc))

    def _copy_ciphertext(self) -> None:
        ct = self.enc_cipher.get("1.0", "end-1c").strip()
        if ct:
            self.clipboard_clear()
            self.clipboard_append(ct)
            self.enc_status.configure(text="Ciphertext copied to clipboard.", foreground=ACCENT)

    def _send_to_decrypt(self) -> None:
        ct = self.enc_cipher.get("1.0", "end-1c").strip()
        if not ct:
            self._on_encrypt()
            ct = self.enc_cipher.get("1.0", "end-1c").strip()
        if ct:
            self.dec_cipher.delete("1.0", "end")
            self.dec_cipher.insert("1.0", ct)
            self.dec_key_var.set(self.enc_key_var.get())
            self.notebook.select(self.decrypt_tab)

    # ------------------------------------------------------------------
    # Screen 2: Decrypt
    # ------------------------------------------------------------------
    def _build_decrypt_screen(self) -> None:
        card = self._make_card(self.decrypt_tab)
        card.pack(fill="both", expand=True)

        ttk.Label(card, text="Encrypted Ciphertext", style="Heading.TLabel").pack(anchor="w")
        self.dec_cipher = self._make_text(card, height=5, mono=True)
        self.dec_cipher.pack(fill="x", pady=(6, 14))

        key_row = ttk.Frame(card, style="Card.TFrame")
        key_row.pack(fill="x", pady=(0, 10))

        ttk.Label(key_row, text="Secret Key:", style="Card.TLabel").pack(side="left")
        self.dec_key_var = tk.StringVar(value="MyKey123")
        self.dec_key_entry = self._make_entry(key_row, self.dec_key_var, width=24, show="•")
        self.dec_key_entry.pack(side="left", padx=(8, 10))

        self.dec_show_key = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            key_row,
            text="Show key",
            variable=self.dec_show_key,
            command=lambda: self.dec_key_entry.configure(show="" if self.dec_show_key.get() else "•"),
        ).pack(side="left")

        btn_row = ttk.Frame(card, style="Card.TFrame")
        btn_row.pack(fill="x", pady=(0, 16))
        ttk.Button(btn_row, text="Decrypt", style="Primary.TButton", command=self._on_decrypt).pack(side="left")
        ttk.Button(btn_row, text="Clear", style="Secondary.TButton", command=self._clear_decrypt).pack(
            side="left", padx=(8, 0)
        )

        ttk.Label(card, text="Decrypted Message", style="Heading.TLabel").pack(anchor="w")
        self.dec_plain = self._make_text(card, height=5, mono=False)
        self.dec_plain.pack(fill="both", expand=True, pady=(6, 8))

        self.dec_status = ttk.Label(card, text="", style="Muted.TLabel")
        self.dec_status.pack(anchor="w")

    def _on_decrypt(self) -> None:
        ct = self.dec_cipher.get("1.0", "end-1c").strip()
        if not ct:
            messagebox.showwarning("Ciphertext Required", "Please paste the encrypted ciphertext.")
            return
        try:
            key_bytes = des_core.normalize_key(self.dec_key_var.get(), "text")
            pt = des_core.decrypt_message(ct, key_bytes, mode="CBC", input_format="hex")
            self.dec_plain.delete("1.0", "end")
            self.dec_plain.insert("1.0", pt)
            self.dec_status.configure(text=f"Decrypted {len(pt)} characters.", foreground=SUCCESS)
            self.footer_lbl.configure(text="Message decrypted successfully.")
        except ValueError as exc:
            self.dec_status.configure(text="Decryption failed: check your key or ciphertext.", foreground=DANGER)
            messagebox.showerror("Decryption Failed", str(exc))

    def _clear_decrypt(self) -> None:
        self.dec_cipher.delete("1.0", "end")
        self.dec_plain.delete("1.0", "end")
        self.dec_status.configure(text="")

    # ------------------------------------------------------------------
    # Screen 3: Security Analysis
    # ------------------------------------------------------------------
    def _build_analysis_screen(self) -> None:
        card = self._make_card(self.analysis_tab)
        card.pack(fill="both", expand=True)

        # --- Section 1: Avalanche Effect ---
        ttk.Label(card, text="1. Avalanche Effect", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(
            card,
            text="A 1-bit change in the message or key should scramble roughly 50% of the ciphertext bits.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 10))

        av_row = ttk.Frame(card, style="Card.TFrame")
        av_row.pack(fill="x", pady=(0, 8))

        ttk.Label(av_row, text="Message:", style="Card.TLabel").pack(side="left")
        self.av_pt_var = tk.StringVar(value="TestMsg1")
        self._make_entry(av_row, self.av_pt_var, width=16).pack(side="left", padx=(6, 16))

        ttk.Label(av_row, text="Key:", style="Card.TLabel").pack(side="left")
        self.av_key_var = tk.StringVar(value="MyKey123")
        self._make_entry(av_row, self.av_key_var, width=16).pack(side="left", padx=(6, 0))

        av_btn_row = ttk.Frame(card, style="Card.TFrame")
        av_btn_row.pack(fill="x", pady=(0, 10))
        ttk.Button(
            av_btn_row,
            text="Flip 1 Bit in Message",
            style="Primary.TButton",
            command=lambda: self._run_avalanche("plaintext"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            av_btn_row,
            text="Flip 1 Bit in Key",
            style="Secondary.TButton",
            command=lambda: self._run_avalanche("key"),
        ).pack(side="left")

        av_box = tk.Frame(card, bg=BG_SUBTLE, highlightthickness=1, highlightbackground=BORDER, padx=12, pady=10)
        av_box.pack(fill="x", pady=(0, 10))

        self.av_orig_lbl = ttk.Label(av_box, text="Original:  —", style="Mono.TLabel")
        self.av_orig_lbl.pack(anchor="w")
        self.av_mod_lbl = ttk.Label(av_box, text="Modified:  —", style="Mono.TLabel")
        self.av_mod_lbl.pack(anchor="w", pady=(3, 6))

        av_bar_row = ttk.Frame(av_box, style="Subtle.TFrame")
        av_bar_row.pack(fill="x")
        self.av_bar = ttk.Progressbar(av_bar_row, mode="determinate", maximum=100, length=240)
        self.av_bar.pack(side="left", padx=(0, 12))
        self.av_pct_lbl = ttk.Label(av_bar_row, text="", style="Subtle.TLabel")
        self.av_pct_lbl.pack(side="left")

        ttk.Separator(card, orient="horizontal").pack(fill="x", pady=(6, 14))

        # --- Section 2: Brute-Force Attack & 56-bit Estimate ---
        ttk.Label(card, text="2. Reduced-Key Brute-Force & 56-Bit Crack Estimate", style="Heading.TLabel").pack(
            anchor="w"
        )
        ttk.Label(
            card,
            text="Tests every key in a reduced key space, then estimates how long a full 56-bit DES attack takes.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 10))

        bf_row = ttk.Frame(card, style="Card.TFrame")
        bf_row.pack(fill="x", pady=(0, 10))

        ttk.Label(bf_row, text="Key Size:", style="Card.TLabel").pack(side="left")
        self.bf_bits_var = tk.StringVar(value="12")
        ttk.Combobox(
            bf_row,
            textvariable=self.bf_bits_var,
            values=["8", "10", "12", "14", "16"],
            width=6,
            state="readonly",
        ).pack(side="left", padx=(8, 4))
        ttk.Label(bf_row, text="bits", style="Muted.TLabel").pack(side="left", padx=(0, 16))

        self.bf_btn = ttk.Button(
            bf_row, text="Run Brute-Force Attack", style="Primary.TButton", command=self._start_brute_force
        )
        self.bf_btn.pack(side="left", padx=(0, 8))

        self.bf_stop_btn = ttk.Button(
            bf_row, text="Stop", style="Secondary.TButton", command=self._stop_brute_force, state="disabled"
        )
        self.bf_stop_btn.pack(side="left")

        self.bf_progress = ttk.Progressbar(card, mode="determinate", maximum=100)
        self.bf_progress.pack(fill="x", pady=(2, 10))

        bf_box = tk.Frame(card, bg=BG_SUBTLE, highlightthickness=1, highlightbackground=BORDER, padx=12, pady=10)
        bf_box.pack(fill="x")

        self.bf_result_lbl = ttk.Label(
            bf_box,
            text="Click 'Run Brute-Force Attack' to recover a reduced-size key live.",
            style="Subtle.TLabel",
        )
        self.bf_result_lbl.pack(anchor="w")
        self.bf_estimate_lbl = ttk.Label(bf_box, text="", style="Subtle.TLabel")
        self.bf_estimate_lbl.pack(anchor="w", pady=(4, 0))

        self._run_avalanche("plaintext")

    def _run_avalanche(self, target: str) -> None:
        try:
            key_bytes = des_core.normalize_key(self.av_key_var.get(), "text")
            res = des_core.measure_avalanche(self.av_pt_var.get(), key_bytes, target=target, bit_index=0)
        except ValueError as exc:
            messagebox.showerror("Error", str(exc))
            return

        kind = "Message" if target == "plaintext" else "Key"
        self.av_orig_lbl.configure(text=f"Original Ciphertext:          {res.original_ct_hex}")
        self.av_mod_lbl.configure(text=f"After 1-Bit {kind:<7} Flip:    {res.modified_ct_hex}")
        self.av_bar["value"] = res.percent_changed
        self.av_pct_lbl.configure(
            text=f"{res.bits_changed}/{res.total_bits} bits changed ({res.percent_changed:.1f}%)",
            foreground=SUCCESS,
        )

    def _start_brute_force(self) -> None:
        if self._bf_running:
            return
        bit_width = int(self.bf_bits_var.get())
        self._bf_running = True
        self._bf_stop = False
        self.bf_btn.configure(state="disabled")
        self.bf_stop_btn.configure(state="normal")
        self.bf_progress["value"] = 0
        self.bf_result_lbl.configure(text=f"Searching up to {1 << bit_width:,} keys...", foreground=ACCENT)
        self.bf_estimate_lbl.configure(text="")

        def progress_cb(attempts: int, total: int) -> None:
            pct = (attempts / total) * 100.0
            try:
                self.after(0, lambda: self.bf_progress.configure(value=pct))
            except (RuntimeError, tk.TclError):
                pass

        def worker() -> None:
            res = des_core.run_reduced_brute_force(
                sample_plaintext="Secret!",
                bit_width=bit_width,
                progress_cb=progress_cb,
                stop_flag=lambda: self._bf_stop,
            )
            try:
                self.after(0, lambda: self._on_brute_force_done(res))
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _on_close(self) -> None:
        self._bf_stop = True
        self.destroy()

    def _stop_brute_force(self) -> None:
        self._bf_stop = True

    def _on_brute_force_done(self, res: des_core.BruteForceResult) -> None:
        self._bf_running = False
        self.bf_btn.configure(state="normal")
        self.bf_stop_btn.configure(state="disabled")
        self.bf_progress["value"] = (res.attempts / res.total_keyspace) * 100.0

        if res.found:
            self.bf_result_lbl.configure(
                text=(
                    f"Cracked in {res.attempts:,} attempts ({res.elapsed_seconds:.2f}s @ "
                    f"{res.keys_per_second:,.0f} keys/sec)  |  Recovered: '{res.recovered_plaintext}'"
                ),
                foreground=SUCCESS,
            )
        else:
            self.bf_result_lbl.configure(
                text=f"Stopped after {res.attempts:,} attempts ({res.keys_per_second:,.0f} keys/sec).",
                foreground=DANGER,
            )

        avg_keys = float(1 << 55)
        python_est = des_core.format_duration(avg_keys / max(res.keys_per_second, 1.0))
        hw_est = des_core.format_duration(avg_keys / 90_000_000_000.0)
        self.bf_estimate_lbl.configure(
            text=(
                f"Full 56-bit DES estimate (2^55 avg keys): ~{python_est} on this Python thread, "
                f"or ~{hw_est} on dedicated hardware (90B keys/sec) — why DES was replaced by AES."
            ),
            foreground=FG_MUTED,
        )


def main() -> None:
    app = DesApp()
    app.mainloop()


if __name__ == "__main__":
    main()
