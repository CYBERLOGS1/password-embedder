# StegoVault

Encrypts a message or password and hides it inside an image (PNG) or audio file (WAV), using a Rich terminal dashboard with a live progress bar and an animated ASCII padlock (open → working → locked/open).

## How it works

- **Encryption**: your secret is encrypted with **Fernet (AES-128-CBC + HMAC)**. The key is derived from your passphrase with **PBKDF2-HMAC-SHA256** (390,000 iterations) and a random 16-byte salt, so the same passphrase never produces the same key twice.
- **Hiding (steganography)**: the encrypted bytes are written into the **least-significant bit** of each color channel byte (images) or each raw audio sample byte (audio). A 4-byte header stores the payload length so extraction knows exactly how many bits to read back.
- Because LSB steganography needs every bit to survive intact, output files are always saved lossless: images as **PNG**, audio as **WAV**. (JPEG/MP3 compression would destroy the hidden bits, so the tool forces the correct extension automatically.)

## Requirements

```bash
pip install rich pillow numpy cryptography
```

## Usage

Interactive dashboard (recommended):

```bash
python stego_vault.py
```

Walks you through: pick Hide/Reveal → pick Image/Audio → enter file paths → enter the secret → set a passphrase → confirm capacity → watch the padlock lock/unlock as it processes.

Direct CLI (still prompts for the secret and passphrase — those are never passed as arguments, for safety):

```bash
python stego_vault.py hide   --carrier image --input photo.png   --output secret.png
python stego_vault.py hide   --carrier audio --input song.wav    --output secret.wav
python stego_vault.py reveal --carrier image --input secret.png
python stego_vault.py reveal --carrier audio --input secret.wav
```

## Notes & limits

- **Capacity**: roughly `(width × height × 3) / 8` bytes for an image, `(samples × channels × sample_width) / 8` bytes for audio. The dashboard shows a capacity check before it lets you proceed.
- **Audio input must be WAV (PCM)**. If you have an MP3, convert it to WAV first (e.g. with `ffmpeg -i song.mp3 song.wav`).
- **Don't re-compress or re-save the output file** through anything lossy afterward (e.g. don't re-export the PNG as JPEG) — that will destroy the hidden data.
- Forgetting the passphrase means the secret is unrecoverable — there's no backdoor, by design.
- This hides data from casual/visual inspection; it's not resistant to targeted statistical steganalysis. Treat it as obfuscation layered on top of real encryption, not a replacement for the encryption itself.
