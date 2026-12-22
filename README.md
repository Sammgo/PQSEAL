# pqseal

```
 ██████╗  ██████╗ ███████╗███████╗ █████╗ ██╗
 ██╔══██╗██╔═══██╗██╔════╝██╔════╝██╔══██╗██║
 ██████╔╝██║   ██║███████╗█████╗  ███████║██║
 ██╔═══╝ ██║▄▄ ██║╚════██║██╔══╝  ██╔══██║██║
 ██║     ╚██████╔╝███████║███████╗██║  ██║███████╗
 ╚═╝      ╚══▀▀═╝ ╚══════╝╚══════╝╚═╝  ╚═╝╚══════╝
```

**Post-Quantum Secure File Encryption**

pqseal encrypts files using cryptography that is secure against quantum computers. You share your public key with anyone who wants to send you files, they lock the file with it, and only you (with your secret key) can unlock it. You can also seal files for yourself for personal encrypted storage.

---

## Why does this exist?

Most encryption used today (RSA, elliptic curve) can be broken by a sufficiently powerful quantum computer. pqseal uses **lattice-based cryptography**, a completely different mathematical approach that quantum computers cannot efficiently attack. It combines:

- **Module-LWE or Ring-LWR**: post-quantum key exchange
- **AES-256-GCM**: standard symmetric encryption for the actual file data
- **FO Transform**: a cryptographic technique that upgrades the scheme to be secure even against active attackers

---

## Requirements

- **Go 1.24.2 or later** — download at [go.dev/dl](https://go.dev/dl/)
- A terminal (any terminal on Linux, macOS, or Windows with WSL)
- An internet connection (only for the first build, to download dependencies)

---

## Installation

```bash
# 1. Clone or download the source
git clone https://github.com/SamToTheEnd/pqseal.git
cd pqseal

# 2. Build the binary
go build -o pqseal .
```

---

## Running

```bash
./pqseal
```

On first run, pqseal creates two folders next to the binary:

```
keys/    ← your key pairs live here (.pub and .key files)
files/   ← place files you want to encrypt here; sealed output goes here too
```

---

## Directory Layout

```
pqseal/
├── pqseal          the binary
├── keys/
│   ├── alice.pub   public (encapsulation) key: safe to share
│   └── alice.key   secret (decapsulation) key: keep private
└── files/
    ├── secret.pdf          original plaintext file
    └── secret.pdf.pqseal   sealed (encrypted) file
```

**Keys**: when you run **Generate Keypair** and enter the name `alice`, the files `keys/alice.pub` and `keys/alice.key` are created automatically.

**Files**: copy or move any file you want to encrypt into `files/` before sealing it. In every form, enter **filenames only** (with their extension) — pqseal prepends the correct directory automatically. For example, type `document.pdf`, not `files/document.pdf`.

---

## Quick Start: Seal a File for Yourself

Use this when you want to encrypt your own files for personal storage. Only you, with your own secret key, can decrypt them.

### Step 1: Generate your keypair

Run pqseal and choose **Generate Keypair**. Enter a name (e.g. `alice`). This creates:

| File | What it is |
|------|-----------|
| `keys/alice.pub` | Public key — used to seal files |
| `keys/alice.key` | Secret key — keep this private |

### Step 2: Seal a file

Copy the file into `files/`, then choose **Seal Own File**. Enter:
- Your key name: `alice`
- Input file: `document.pdf`
- Output file: `document.pdf.pqseal`

The plaintext file is deleted automatically once the sealed file is written.

### Step 3: Decrypt later

Choose **Decrypt File** and provide:
- Public key: `alice.pub`
- Secret key: `alice.key`
- Input: `document.pdf.pqseal`
- Output: `document.pdf`

The sealed file is deleted automatically once the plaintext is recovered.

---

## Quick Start: Encrypt a File for Someone Else

This is how you send an encrypted file to another person. Say Alice wants to receive a file from Bob.

### Step 1: Alice generates a keypair

Alice runs pqseal and chooses **Generate Keypair**. She picks a name (e.g. `alice`) and gets:

| File | What to do with it |
|------|-------------------|
| `keys/alice.pub` | Share freely — email it, post it, whatever |
| `keys/alice.key` | Keep private — never share this |

### Step 2: Bob encrypts a file for Alice

Bob copies `alice.pub` into his `keys/` folder and the file into his `files/` folder. He chooses **Encrypt File** and provides:
- `alice.pub`
- `secret.pdf`
- `secret.pdf.pqseal`

The original `secret.pdf` is deleted once sealing succeeds. Bob sends `files/secret.pdf.pqseal` to Alice.

### Step 3: Alice decrypts the file

Alice places the received `.pqseal` file in her `files/` folder and chooses **Decrypt File**:
- `alice.pub`
- `alice.key`
- `secret.pdf.pqseal`
- `secret.pdf`

The sealed file is deleted once decryption succeeds.

---

## TUI Navigation Reference

| Key | Action |
|-----|--------|
| `↑` / `↓` or `j` / `k` | Move cursor up/down |
| `Enter` or `Space` | Select / confirm |
| `1`–`6` | Jump directly to a menu item (main menu only) |
| `Tab` | Move to the next input field |
| `Shift+Tab` | Move to the previous input field |
| `Esc` | Go back to the previous screen |
| `q` or `Ctrl+C` | Quit |

### Main Menu Options

```
  ▶ Generate Keypair  [1]   Create a new public/secret key pair in keys/
    Seal Own File     [2]   Encrypt a file with your own key for personal storage
    Encrypt File      [3]   Seal a file for a recipient using their public key
    Decrypt File      [4]   Unseal a file using your secret key
    About             [5]   Learn what is happening under the hood
    Exit              [6]
```

---

## Choosing a Scheme (when generating keys)

When you generate a keypair, pqseal asks you to pick a cryptographic scheme. If you are unsure, pick **Defaults** — it is safe and fast.

| Option | What it means |
|--------|--------------|
| **Defaults** | 128-bit Module-LWE. No configuration needed. |
| **Module-LWE** | Configurable lattice scheme. You can dial up security at the cost of speed. |
| **Ring-LWR** | A rounding-based variant. Deterministic noise (no Gaussian sampler). |

> **Important:** The scheme used to generate a keypair is embedded in both the key files and any file encrypted with those keys. You do not need to remember which scheme you used — pqseal figures it out automatically when decrypting.

### Module-LWE Parameters (advanced)

| Parameter | Default | Meaning |
|-----------|---------|---------|
| Ring Dimension (N) | 256 | Polynomial degree. Larger = slower but more secure. Must be a power of 2. |
| Ciphertext Modulus (Q) | 65537 | Prime modulus. Default works for all N up to 32768. |
| Plaintext Modulus (P) | 256 | Leave this at 256 (one byte per coefficient). |
| Gaussian Error (σ) | 0.5 | Error standard deviation. 3.2 is NIST-level; 0.5 is smaller/faster. |
| Module Rank (k) | 2 | Security level: 2 ≈ 128-bit, 3 ≈ 192-bit, 4 ≈ 256-bit. |

### Ring-LWR Parameters (advanced)

| Parameter | Default | Meaning |
|-----------|---------|---------|
| Ring Dimension (N) | 256 | Same as above. |
| Ciphertext Modulus (Q) | 65537 | Same as above. |
| Rounding Bits | 10 | Bits discarded to create "noise". Typical range: 8–12. |

---

## File Format

Sealed files (`.pqseal`) use a self-describing binary format so they carry everything needed for decryption:

```
[6 bytes]  "PQSEAL"          Magic header: identifies the file type
[1 byte]   Version           File format version (currently 0x01)
[1 byte]   Scheme ID         0x01 = Module-LWE, 0x02 = Ring-LWR
[4 bytes]  Params length     Length of the JSON parameter block
[N bytes]  JSON parameters   Crypto parameters used during keygen
[4 bytes]  KEM CT length     Length of the KEM ciphertext
[N bytes]  KEM ciphertext    The encapsulated key (lattice ciphertext)
[12 bytes] AES-GCM nonce     Random nonce for AES encryption
[8 bytes]  Payload length    Length of the AES-encrypted payload
[N bytes]  AES-256-GCM data  The encrypted file content
```

The file content is encrypted with AES-256-GCM. The 256-bit AES key is derived from the lattice KEM shared secret and never written to disk.

---

## Key File Format

Key files are binary and self-contained:

- **`.pub`**: encapsulation key. Safe to share publicly.
- **`.key`**: decapsulation key. Treat like a password, never share it.

Both files embed the cryptographic parameters, so pqseal can always reconstruct the correct scheme when loading them.

---

## Additional Notes

- **Do not reuse keys across different security levels.** If you generate a key with k=2 and later want k=4, generate a new keypair.
- **pqseal provides IND-CCA2 security** via the Fujisaki-Okamoto (FO) transform — it is secure even against adversaries who can ask for decryptions of chosen ciphertexts.
- **AES-256-GCM provides authenticated encryption** — if anyone tampers with the sealed file, decryption will fail with an error rather than producing garbled output.

---

## Dependencies

| Package | Purpose |
|---------|---------|
| `github.com/tuneinsight/lattigo/v5` | Lattice ring arithmetic (NTT, polynomial operations) |
| `github.com/charmbracelet/bubbletea` | Terminal UI framework |
| `github.com/charmbracelet/lipgloss` | Terminal styling and colors |
| `github.com/charmbracelet/bubbles` | UI components (text inputs, spinner) |

---

## Running Tests

```bash
go test ./...
```
