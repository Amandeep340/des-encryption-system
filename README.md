# DES-Based Message Encryption System (PBA 1)

A pure-Python desktop GUI application (`tkinter`) that implements the **Data Encryption Standard (DES - FIPS 46-3)** from scratch and demonstrates why 56-bit DES is no longer secure.

## Features

1. **Encrypt Screen**
   - Supports **CBC** (random 8-byte IV prepended) and **ECB** modes with PKCS#7 padding.
   - Accepts text keys (UTF-8 padded/truncated to 8 bytes) or 16-character hex keys, plus a random key generator.
   - Outputs ciphertext in **Hex** or **Base64** with one-click copy or transfer to the Decrypt tab.
2. **Decrypt Screen**
   - Decrypts Hex or Base64 ciphertext back to UTF-8 plaintext with padding and key validation.
3. **Security Analysis Screen**
   - **Avalanche Effect**: Flips 1 bit in either the plaintext or key and charts the Hamming distance across all 16 Feistel rounds.
   - **Reduced-Key Brute-Force Attack**: Encrypts a sample message with a secret N-bit key (8–16 bits) and runs a live brute-force search to recover the key and measure keys/sec.
   - **Full 56-Bit Crack Time Estimator**: Extrapolates the measured Python speed alongside modern CPU, EFF *Deep Crack* (1998), and GPU/FPGA cluster speeds.

## Requirements

- Python 3.10+ (with standard library `tkinter`; no external packages required)

## Running the App

```powershell
python app.py
```

## Running Tests

```powershell
python -m unittest test_des.py -v
```
