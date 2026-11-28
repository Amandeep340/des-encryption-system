"""
DES-Based Message Encryption System (PBA 1)
Simple, user-friendly desktop GUI with three screens:
1. Encrypt
2. Decrypt
3. Security Analysis
"""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import messagebox, ttk

import des_core

# Clean, calm color palette
BG_APP = "#f8fafc"
BG_CARD = "#ffffff"
BG_INPUT = "#f1f5f9"
FG_TEXT = "#0f172a"
FG_MUTED = "#64748b"
ACCENT = "#2563eb"
ACCENT_HOVER = "#1d4ed8"
SUCCESS = "#059669"
BORDER = "#cbd5e1"


class DesApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("DES Message Encryption")
        self.geometry("760x600")
        self.minsize(680, 540)
        self.configure(bg=BG_APP)

        self._bf_running = False

        self._configure_styles()
        self._build_header()
        self._build_tabs()

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background=BG_APP)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("TLabel", background=BG_APP, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=BG_CARD, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=BG_CARD, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=BG_APP, foreground=FG_TEXT, font=("Segoe UI", 16, "bold"))
        style.configure("Heading.TLabel", background=BG_CARD, foreground=FG_TEXT, font=("Segoe UI", 11, "bold"))

        style.configure("TNotebook", background=BG_APP, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#e2e8f0",
            foreground=FG_MUTED,
            padding=[18, 8],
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
        style.map("Secondary.TButton", background=[("active", "#cbd5e1")])

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=BG_INPUT,
            background=ACCENT,
            borderwidth=0,
        )

    def _make_text(self, parent: tk.Widget, height: int = 5) -> tk.Text:
        return tk.Text(
            parent,
            height=height,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=ACCENT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("Segoe UI", 10),
            wrap="word",
            padx=10,
            pady=8,
        )

    def _make_entry(self, parent: tk.Widget, textvariable: tk.StringVar, width: int = 30) -> tk.Entry:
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
            font=("Segoe UI", 10),
        )

    def _build_header(self) -> None:
        hdr = ttk.Frame(self)
        hdr.pack(fill="x", padx=24, pady=(18, 8))
        ttk.Label(hdr, text="DES Message Encryption", style="Title.TLabel").pack(anchor="w")

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=24, pady=(4, 20))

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
        card = ttk.Frame(self.encrypt_tab, style="Card.TFrame", padding=24)
        card.pack(fill="both", expand=True)

        ttk.Label(card, text="Message", style="Card.TLabel").pack(anchor="w")
        self.enc_plain = self._make_text(card, height=5)
        self.enc_plain.pack(fill="x", pady=(6, 14))
        self.enc_plain.insert("1.0", "Hello, this is a secret message!")

        key_row = ttk.Frame(card, style="Card.TFrame")
        key_row.pack(fill="x", pady=(0, 16))
        ttk.Label(key_row, text="Secret Key:", style="Card.TLabel").pack(side="left")
        self.enc_key_var = tk.StringVar(value="MyKey123")
        self._make_entry(key_row, self.enc_key_var, width=28).pack(side="left", padx=(10, 16))
        ttk.Button(key_row, text="Encrypt", style="Primary.TButton", command=self._on_encrypt).pack(side="left")
        ttk.Button(key_row, text="Copy Result", style="Secondary.TButton", command=self._copy_ciphertext).pack(
            side="left", padx=(8, 0)
        )

        ttk.Label(card, text="Encrypted Ciphertext", style="Card.TLabel").pack(anchor="w")
        self.enc_cipher = self._make_text(card, height=5)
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
            self.enc_status.configure(text="Encrypted successfully.", foreground=SUCCESS)
        except ValueError as exc:
            messagebox.showerror("Error", str(exc))

    def _copy_ciphertext(self) -> None:
        ct = self.enc_cipher.get("1.0", "end-1c").strip()
        if ct:
            self.clipboard_clear()
            self.clipboard_append(ct)
            self.enc_status.configure(text="Copied to clipboard.", foreground=ACCENT)

    # ------------------------------------------------------------------
    # Screen 2: Decrypt
    # ------------------------------------------------------------------
    def _build_decrypt_screen(self) -> None:
        card = ttk.Frame(self.decrypt_tab, style="Card.TFrame", padding=24)
        card.pack(fill="both", expand=True)

        ttk.Label(card, text="Encrypted Ciphertext", style="Card.TLabel").pack(anchor="w")
        self.dec_cipher = self._make_text(card, height=5)
        self.dec_cipher.pack(fill="x", pady=(6, 14))

        key_row = ttk.Frame(card, style="Card.TFrame")
        key_row.pack(fill="x", pady=(0, 16))
        ttk.Label(key_row, text="Secret Key:", style="Card.TLabel").pack(side="left")
        self.dec_key_var = tk.StringVar(value="MyKey123")
        self._make_entry(key_row, self.dec_key_var, width=28).pack(side="left", padx=(10, 16))
        ttk.Button(key_row, text="Decrypt", style="Primary.TButton", command=self._on_decrypt).pack(side="left")
        ttk.Button(key_row, text="Clear", style="Secondary.TButton", command=self._clear_decrypt).pack(
            side="left", padx=(8, 0)
        )

        ttk.Label(card, text="Decrypted Message", style="Card.TLabel").pack(anchor="w")
        self.dec_plain = self._make_text(card, height=5)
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
            self.dec_status.configure(text="Decrypted successfully.", foreground=SUCCESS)
        except ValueError as exc:
            self.dec_status.configure(text="Decryption failed: check your key or ciphertext.", foreground="#dc2626")
            messagebox.showerror("Decryption Failed", str(exc))

    def _clear_decrypt(self) -> None:
        self.dec_cipher.delete("1.0", "end")
        self.dec_plain.delete("1.0", "end")
        self.dec_status.configure(text="")

    # ------------------------------------------------------------------
    # Screen 3: Security Analysis
    # ------------------------------------------------------------------
    def _build_analysis_screen(self) -> None:
        container = ttk.Frame(self.analysis_tab, style="Card.TFrame", padding=24)
        container.pack(fill="both", expand=True)

        # Section 1: Avalanche Effect
        ttk.Label(container, text="1. Avalanche Effect", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(
            container,
            text="Changing just 1 bit of the message or key completely scrambles the ciphertext.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 10))

        av_controls = ttk.Frame(container, style="Card.TFrame")
        av_controls.pack(fill="x", pady=(0, 10))

        ttk.Label(av_controls, text="Message:", style="Card.TLabel").pack(side="left")
        self.av_pt_var = tk.StringVar(value="TestMsg1")
        self._make_entry(av_controls, self.av_pt_var, width=14).pack(side="left", padx=(6, 12))

        ttk.Label(av_controls, text="Key:", style="Card.TLabel").pack(side="left")
        self.av_key_var = tk.StringVar(value="MyKey123")
        self._make_entry(av_controls, self.av_key_var, width=14).pack(side="left", padx=(6, 12))

        ttk.Button(
            av_controls,
            text="Flip 1 Bit in Message",
            style="Primary.TButton",
            command=lambda: self._run_avalanche("plaintext"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            av_controls,
            text="Flip 1 Bit in Key",
            style="Secondary.TButton",
            command=lambda: self._run_avalanche("key"),
        ).pack(side="left")

        self.av_result_lbl = ttk.Label(container, text="", style="Card.TLabel")
        self.av_result_lbl.pack(anchor="w", pady=(4, 18))

        ttk.Separator(container, orient="horizontal").pack(fill="x", pady=(0, 18))

        # Section 2: Brute-Force Attack & 56-bit Estimate
        ttk.Label(container, text="2. Reduced-Key Brute-Force Attack", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(
            container,
            text="Tests every possible key in a smaller key space, then estimates the time for a full 56-bit DES key.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 10))

        bf_controls = ttk.Frame(container, style="Card.TFrame")
        bf_controls.pack(fill="x", pady=(0, 10))

        ttk.Label(bf_controls, text="Key Size:", style="Card.TLabel").pack(side="left")
        self.bf_bits_var = tk.StringVar(value="12")
        ttk.Combobox(
            bf_controls,
            textvariable=self.bf_bits_var,
            values=["8", "10", "12", "14", "16"],
            width=6,
            state="readonly",
        ).pack(side="left", padx=(8, 4))
        ttk.Label(bf_controls, text="bits", style="Muted.TLabel").pack(side="left", padx=(0, 16))

        self.bf_btn = ttk.Button(
            bf_controls, text="Run Brute-Force Attack", style="Primary.TButton", command=self._start_brute_force
        )
        self.bf_btn.pack(side="left")

        self.bf_progress = ttk.Progressbar(container, mode="determinate", maximum=100)
        self.bf_progress.pack(fill="x", pady=(4, 10))

        self.bf_result_lbl = ttk.Label(container, text="Click 'Run Brute-Force Attack' to start.", style="Card.TLabel")
        self.bf_result_lbl.pack(anchor="w", pady=(0, 6))

        self.bf_estimate_lbl = ttk.Label(container, text="", style="Muted.TLabel")
        self.bf_estimate_lbl.pack(anchor="w")

        self._run_avalanche("plaintext")

    def _run_avalanche(self, target: str) -> None:
        try:
            key_bytes = des_core.normalize_key(self.av_key_var.get(), "text")
            res = des_core.measure_avalanche(self.av_pt_var.get(), key_bytes, target=target, bit_index=0)
        except ValueError as exc:
            messagebox.showerror("Error", str(exc))
            return

        label = "message" if target == "plaintext" else "key"
        self.av_result_lbl.configure(
            text=(
                f"Flipped 1 bit in {label}:\n"
                f"Original:  {res.original_ct_hex}\n"
                f"Modified:  {res.modified_ct_hex}\n"
                f"Result:    {res.bits_changed} of {res.total_bits} bits changed ({res.percent_changed:.1f}%)"
            ),
            foreground=FG_TEXT,
        )

    def _start_brute_force(self) -> None:
        if self._bf_running:
            return
        bit_width = int(self.bf_bits_var.get())
        self._bf_running = True
        self.bf_btn.configure(state="disabled")
        self.bf_progress["value"] = 0
        self.bf_result_lbl.configure(text=f"Searching {1 << bit_width:,} keys...", foreground=ACCENT)
        self.bf_estimate_lbl.configure(text="")

        def progress_cb(attempts: int, total: int) -> None:
            pct = (attempts / total) * 100.0
            self.after(0, lambda: self.bf_progress.configure(value=pct))

        def worker() -> None:
            res = des_core.run_reduced_brute_force(
                sample_plaintext="Secret!",
                bit_width=bit_width,
                progress_cb=progress_cb,
            )
            self.after(0, lambda: self._on_brute_force_done(res))

        threading.Thread(target=worker, daemon=True).start()

    def _on_brute_force_done(self, res: des_core.BruteForceResult) -> None:
        self._bf_running = False
        self.bf_btn.configure(state="normal")
        self.bf_progress["value"] = 100

        self.bf_result_lbl.configure(
            text=(
                f"Cracked in {res.attempts:,} attempts ({res.elapsed_seconds:.2f}s, {res.keys_per_second:,.0f} keys/sec) — "
                f"Recovered message: '{res.recovered_plaintext}'"
            ),
            foreground=SUCCESS,
        )

        # Estimate full 56-bit DES crack time (average = 2^55 keys)
        avg_keys = float(1 << 55)
        python_est = des_core.format_duration(avg_keys / max(res.keys_per_second, 1.0))
        eff_est = des_core.format_duration(avg_keys / 90_000_000_000.0)
        self.bf_estimate_lbl.configure(
            text=(
                f"Full 56-bit DES estimate (2^55 avg keys): ~{python_est} on this Python thread, "
                f"or ~{eff_est} on dedicated cracking hardware (90B keys/sec) — which is why DES is obsolete."
            )
        )


def main() -> None:
    app = DesApp()
    app.mainloop()


if __name__ == "__main__":
    main()
