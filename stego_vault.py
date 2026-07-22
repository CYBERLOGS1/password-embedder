#!/usr/bin/env python3
"""
StegoVault
==========
Encrypts a message or password (AES via Fernet, key derived with PBKDF2-HMAC-SHA256)
and hides the ciphertext inside the least-significant bits of an image (PNG) or
audio (WAV) file. Comes with a Rich terminal dashboard that shows an animated
padlock and a live progress bar while it works.

Usage:
    python stego_vault.py                # interactive dashboard / menu
    python stego_vault.py hide   --carrier image --input photo.png
    python stego_vault.py reveal --carrier image --input photo_hidden.png

Dependencies: rich, pillow, numpy, cryptography
    pip install rich pillow numpy cryptography
"""

import os
import sys
import wave
import base64
import argparse
import time
from pathlib import Path

import numpy as np
from PIL import Image

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from rich.console import Console, Group
from rich.panel import Panel
from rich.live import Live
from rich.text import Text
from rich.align import Align
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn

console = Console()

# ============================================================
#  ASCII PADLOCK ART
# ============================================================

PADLOCK_OPEN = r"""
        ___
       /   \
      |     |
      |     '-------.
                     |
        .---------.  |
        |  ______ |  |
        | (______)|  |
        |         |  |
        '---------'
"""

PADLOCK_LOCKED = r"""
        ___
       /   \
      |     |
    .-'-----'-.
    |         |
    |  _____  |
    | (_____) |
    |         |
    '---------'
"""

PADLOCK_PROCESSING_FRAMES = [
    r"""
        ___
       /   \
      | . . |
    .-'--.--'-.
    |    :    |
    |  ..:..  |
    | (_____) |
    |    *    |
    '---------'
""",
    r"""
        ___
       /   \
      | . . |
    .-'--.--'-.
    |    :    |
    |  ..:..  |
    | (_____) |
    |    +    |
    '---------'
""",
]


def padlock_panel(state="open", title="STEGOVAULT", frame=0):
    if state == "locked":
        art, color, caption = PADLOCK_LOCKED, "bold red", "LOCKED  \u2022  encrypted & hidden"
    elif state == "processing":
        art = PADLOCK_PROCESSING_FRAMES[frame % len(PADLOCK_PROCESSING_FRAMES)]
        color, caption = "bold yellow", "WORKING \u2022 please wait..."
    else:
        art, color, caption = PADLOCK_OPEN, "bold green", "UNLOCKED \u2022 plaintext / idle"

    body = Text(art, style=color)
    aligned_art = Align.center(body)
    cap = Align.center(Text(caption, style=f"{color} bold"))
    return Panel(Group(aligned_art, cap), title=title, border_style=color, padding=(0, 2))


# ============================================================
#  CRYPTO  (PBKDF2-HMAC-SHA256 -> Fernet / AES128-CBC+HMAC)
# ============================================================

KDF_ITERATIONS = 390_000


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def encrypt_message(message: str, password: str) -> bytes:
    salt = os.urandom(16)
    key = derive_key(password, salt)
    token = Fernet(key).encrypt(message.encode("utf-8"))
    return salt + token  # salt prepended so we can re-derive the key on reveal


def decrypt_message(blob: bytes, password: str) -> str:
    salt, token = blob[:16], blob[16:]
    key = derive_key(password, salt)
    return Fernet(key).decrypt(token).decode("utf-8")


# ============================================================
#  STEGANOGRAPHY  (1 bit hidden per byte, LSB, numpy-vectorized)
# ============================================================

HEADER_BYTES = 4  # stores the payload length (big-endian uint32)


def _payload_to_bits(payload: bytes) -> np.ndarray:
    header = len(payload).to_bytes(HEADER_BYTES, "big")
    full = header + payload
    return np.unpackbits(np.frombuffer(full, dtype=np.uint8))


def _embed_bits(carrier: np.ndarray, bits: np.ndarray, progress_cb=None, chunks=40) -> None:
    n = len(bits)
    if n > carrier.size:
        raise ValueError(
            f"Secret too large for this carrier. "
            f"Capacity: {carrier.size // 8:,} bytes, needed: {n // 8:,} bytes."
        )
    chunk_size = max(1, n // chunks)
    for start in range(0, n, chunk_size):
        end = min(start + chunk_size, n)
        carrier[start:end] = (carrier[start:end] & 0xFE) | bits[start:end]
        if progress_cb:
            progress_cb(end / n)


def _extract_bits(carrier: np.ndarray, progress_cb=None) -> bytes:
    header_bits = (carrier[: HEADER_BYTES * 8] & 1).astype(np.uint8)
    payload_len = int.from_bytes(np.packbits(header_bits).tobytes(), "big")

    total_bits = HEADER_BYTES * 8 + payload_len * 8
    if total_bits > carrier.size or payload_len <= 0:
        raise ValueError("No valid hidden payload found (wrong file, or nothing hidden here).")

    if progress_cb:
        progress_cb(0.5)
    all_bits = (carrier[:total_bits] & 1).astype(np.uint8)
    payload = np.packbits(all_bits[HEADER_BYTES * 8:]).tobytes()
    if progress_cb:
        progress_cb(1.0)
    return payload


# ---- Image carrier ----

def get_image_capacity(path) -> int:
    arr = np.array(Image.open(path).convert("RGB"))
    return arr.size // 8


def embed_in_image(input_path, payload: bytes, output_path, progress_cb=None):
    img = Image.open(input_path).convert("RGB")
    arr = np.array(img)
    flat = arr.reshape(-1).copy()
    bits = _payload_to_bits(payload)
    _embed_bits(flat, bits, progress_cb)
    Image.fromarray(flat.reshape(arr.shape), "RGB").save(output_path)


def extract_from_image(input_path, progress_cb=None) -> bytes:
    arr = np.array(Image.open(input_path).convert("RGB"))
    flat = arr.reshape(-1)
    return _extract_bits(flat, progress_cb)


# ---- Audio carrier (WAV / PCM only — must stay lossless) ----

def get_audio_capacity(path) -> int:
    with wave.open(str(path), "rb") as wf:
        n = wf.getnframes() * wf.getsampwidth() * wf.getnchannels()
    return n // 8


def embed_in_audio(input_path, payload: bytes, output_path, progress_cb=None):
    with wave.open(str(input_path), "rb") as wf:
        params = wf.getparams()
        raw = wf.readframes(wf.getnframes())
    frames = np.frombuffer(raw, dtype=np.uint8).copy()
    bits = _payload_to_bits(payload)
    _embed_bits(frames, bits, progress_cb)
    with wave.open(str(output_path), "wb") as wf:
        wf.setparams(params)
        wf.writeframes(frames.tobytes())


def extract_from_audio(input_path, progress_cb=None) -> bytes:
    with wave.open(str(input_path), "rb") as wf:
        raw = wf.readframes(wf.getnframes())
    frames = np.frombuffer(raw, dtype=np.uint8)
    return _extract_bits(frames, progress_cb)


# ============================================================
#  DASHBOARD HELPERS
# ============================================================

def run_with_progress(description: str, work_fn, *args, **kwargs):
    """Runs work_fn(*args, progress_cb=..., **kwargs) while showing an animated
    padlock + progress bar. work_fn must accept a progress_cb(fraction) kwarg."""
    progress = Progress(
        SpinnerColumn(style="yellow"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=42),
        TextColumn("{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
    )
    task_id = progress.add_task(description, total=100)
    frame_counter = {"n": 0}

    def render():
        frame_counter["n"] += 1
        return Group(padlock_panel("processing", frame=frame_counter["n"]), progress)

    result, error = None, None
    with Live(render(), console=console, refresh_per_second=12) as live:
        def cb(frac):
            progress.update(task_id, completed=frac * 100)
            live.update(render())

        try:
            result = work_fn(*args, progress_cb=cb, **kwargs)
        except Exception as e:  # noqa: BLE001
            error = e
        finally:
            progress.update(task_id, completed=100)
            live.update(render())
            time.sleep(0.25)

    if error:
        raise error
    return result


def capacity_table(capacity: int, needed: int) -> Table:
    table = Table(title="Capacity Check", show_header=True, header_style="bold cyan", expand=False)
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Carrier capacity", f"{capacity:,} bytes")
    table.add_row("Payload size", f"{needed:,} bytes")
    pct = (needed / capacity * 100) if capacity else 0
    color = "green" if pct < 80 else "red"
    table.add_row("Utilization", f"[{color}]{pct:.4f} %[/{color}]")
    return table


# ============================================================
#  FLOWS
# ============================================================

def hide_flow(carrier_type, prefill_input=None, prefill_output=None):
    console.print(padlock_panel("open", title=f"HIDE \u2192 {carrier_type.upper()}"))

    input_path = Prompt.ask(f"Path to carrier {carrier_type} file", default=prefill_input or "")
    if not input_path or not os.path.isfile(input_path):
        console.print(f"[bold red]File not found:[/] {input_path or '(empty)'}")
        return

    secret_kind = Prompt.ask("What are you hiding?", choices=["message", "password"], default="message")
    secret = Prompt.ask(
        "Enter the password to hide" if secret_kind == "password" else "Enter the message to hide",
        password=(secret_kind == "password"),
    )
    if not secret:
        console.print("[bold red]Nothing entered — aborting.[/]")
        return

    enc_pass = Prompt.ask("Set an encryption passphrase (you'll need this to reveal it later)", password=True)
    confirm = Prompt.ask("Confirm passphrase", password=True)
    if enc_pass != confirm:
        console.print("[bold red]Passphrases do not match — aborting.[/]")
        return

    ext = ".png" if carrier_type == "image" else ".wav"
    default_out = str(Path(input_path).with_name(Path(input_path).stem + "_hidden" + ext))
    output_path = Prompt.ask("Output file path", default=prefill_output or default_out)
    out_obj = Path(output_path)
    if out_obj.suffix.lower() != ext:
        output_path = str(out_obj.with_suffix(ext))
        console.print(f"[yellow]Note:[/] output must stay lossless \u2192 forced to [cyan]{output_path}[/]")

    try:
        capacity = get_image_capacity(input_path) if carrier_type == "image" else get_audio_capacity(input_path)
    except Exception as e:  # noqa: BLE001
        console.print(f"[bold red]Could not read carrier file:[/] {e}")
        return

    payload = encrypt_message(secret, enc_pass)
    needed = HEADER_BYTES + len(payload)
    console.print(capacity_table(capacity, needed))

    if needed > capacity:
        console.print("[bold red]\u2717 Secret is too large for this carrier file.[/]")
        return
    if not Confirm.ask("Proceed with encryption + embedding?", default=True):
        console.print("[dim]Cancelled.[/]")
        return

    try:
        if carrier_type == "image":
            run_with_progress("Encrypting & embedding into image...", embed_in_image, input_path, payload, output_path)
        else:
            run_with_progress("Encrypting & embedding into audio...", embed_in_audio, input_path, payload, output_path)
    except Exception as e:  # noqa: BLE001
        console.print(padlock_panel("open", title="FAILED"))
        console.print(f"[bold red]Embedding failed:[/] {e}")
        return

    console.print(padlock_panel("locked", title="SECRET HIDDEN"))
    console.print(Panel(
        f"[bold green]\u2713 Secret encrypted and hidden successfully.[/]\nSaved to: [cyan]{output_path}[/]",
        border_style="green",
    ))


def extract_flow(carrier_type, prefill_input=None):
    console.print(padlock_panel("locked", title=f"REVEAL \u2190 {carrier_type.upper()}"))

    input_path = Prompt.ask(f"Path to {carrier_type} file containing the hidden secret", default=prefill_input or "")
    if not input_path or not os.path.isfile(input_path):
        console.print(f"[bold red]File not found:[/] {input_path or '(empty)'}")
        return

    enc_pass = Prompt.ask("Enter the decryption passphrase", password=True)

    try:
        if carrier_type == "image":
            payload = run_with_progress("Scanning image for hidden data...", extract_from_image, input_path)
        else:
            payload = run_with_progress("Scanning audio for hidden data...", extract_from_audio, input_path)
    except Exception as e:  # noqa: BLE001
        console.print(padlock_panel("locked", title="NOT FOUND"))
        console.print(f"[bold red]Extraction failed:[/] {e}")
        return

    try:
        secret = decrypt_message(payload, enc_pass)
    except InvalidToken:
        console.print(padlock_panel("locked", title="ACCESS DENIED"))
        console.print("[bold red]\u2717 Wrong passphrase (or corrupted data).[/]")
        return
    except Exception as e:  # noqa: BLE001
        console.print(f"[bold red]Decryption error:[/] {e}")
        return

    console.print(padlock_panel("open", title="SECRET REVEALED"))
    console.print(Panel(secret, title="\U0001F513 Decrypted Secret", border_style="green", padding=(1, 2)))


# ============================================================
#  MENU / ENTRY POINT
# ============================================================

def main_menu():
    while True:
        console.clear()
        console.print(Panel.fit(
            "[bold cyan]\U0001F510 STEGOVAULT[/]\n[dim]Encrypt + hide secrets inside images & audio[/]",
            border_style="cyan",
        ))
        console.print(padlock_panel("open"))
        console.print(Panel(
            "[bold]1[/] Hide a secret in an IMAGE\n"
            "[bold]2[/] Hide a secret in an AUDIO file (WAV)\n"
            "[bold]3[/] Reveal a secret from an IMAGE\n"
            "[bold]4[/] Reveal a secret from an AUDIO file (WAV)\n"
            "[bold]5[/] Exit",
            title="Main Menu", border_style="cyan",
        ))
        choice = Prompt.ask("Choose an option", choices=["1", "2", "3", "4", "5"], default="5")

        if choice == "1":
            hide_flow("image")
        elif choice == "2":
            hide_flow("audio")
        elif choice == "3":
            extract_flow("image")
        elif choice == "4":
            extract_flow("audio")
        else:
            console.print("[bold cyan]Goodbye![/]")
            break

        Prompt.ask("\n[dim]Press Enter to continue[/]", default="")


def main():
    parser = argparse.ArgumentParser(description="StegoVault - hide encrypted secrets inside images/audio.")
    sub = parser.add_subparsers(dest="command")

    hide_p = sub.add_parser("hide", help="Hide a secret in a carrier file")
    hide_p.add_argument("--carrier", choices=["image", "audio"], required=True)
    hide_p.add_argument("--input", required=True)
    hide_p.add_argument("--output")

    reveal_p = sub.add_parser("reveal", help="Reveal a secret from a carrier file")
    reveal_p.add_argument("--carrier", choices=["image", "audio"], required=True)
    reveal_p.add_argument("--input", required=True)

    args = parser.parse_args()

    if args.command == "hide":
        console.print(Panel.fit("[bold cyan]\U0001F510 STEGOVAULT[/]", border_style="cyan"))
        hide_flow(args.carrier, prefill_input=args.input, prefill_output=args.output)
    elif args.command == "reveal":
        console.print(Panel.fit("[bold cyan]\U0001F510 STEGOVAULT[/]", border_style="cyan"))
        extract_flow(args.carrier, prefill_input=args.input)
    else:
        main_menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Interrupted. Goodbye![/]")
        sys.exit(0)
