# DES-Based Message Encryption System (PBA 1)

A pure-Python desktop GUI application (`tkinter`) that implements the **Data Encryption Standard (DES — FIPS 46-3)** from scratch and demonstrates why 56-bit DES is no longer secure.

## Features

1. **Encrypt Screen**
   - Encrypts arbitrary UTF-8 messages using **DES-CBC** with PKCS#7 padding and a random 8-byte IV.
   - Masked secret key input with a **Show key** toggle, **Copy Ciphertext**, and **Send to Decrypt →** shortcut.
2. **Decrypt Screen**
   - Decrypts hex ciphertext back to the original UTF-8 message with padding and key validation.
3. **Security Analysis Screen**
   - **Avalanche Effect**: Flips 1 bit in either the message or key and displays the original vs. modified ciphertext along with the percentage of bits changed.
   - **Reduced-Key Brute-Force Attack**: Encrypts a sample message with a secret reduced-size key (8–16 bits), runs a live brute-force search to recover it, and estimates the time required to break a full 56-bit DES key.

## Project Structure

- `app.py` — Desktop GUI (`tkinter`) with Encrypt, Decrypt, and Security Analysis screens.
- `des_core.py` — Pure-Python FIPS 46-3 DES implementation, PKCS#7 padding, CBC/ECB modes, avalanche measurement, and brute-force estimator.
- `test_des.py` — Unit tests covering official NIST DES test vectors, round-trip encryption/decryption, avalanche metrics, and reduced-key brute-force recovery.

## Requirements

- Python 3.10+ (standard library only; no external packages required)

## Running the App

```powershell
python app.py
```

## Running Tests

```powershell
python -m unittest test_des.py -v
```
