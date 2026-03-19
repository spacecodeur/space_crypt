# SpaceCrypt

Symmetric passphrase-based encryption CLI tool.

## Algorithms

| Component | Algorithm | Parameters |
|-----------|-----------|------------|
| Encryption | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit auth tag |
| Key Derivation (KDF) | Argon2id v0x13 | m=64 MiB, t=3, p=1 |
| Output encoding | BASE32 (RFC 4648) | |

## Binary format

SpaceCrypt output is a BASE32-encoded string representing a binary blob with the following layout:

```
Offset  Size    Content
──────  ──────  ───────────────────────────────────────
0       1       Format version (0x01)
1       1       Cipher ID (0x01 = AES-256-GCM)
2       1       KDF ID (0x01 = Argon2id)
3       4       Argon2 m_cost (big-endian, in KiB)
7       4       Argon2 t_cost (big-endian, iterations)
11      4       Argon2 p_cost (big-endian, parallelism)
15      32      Salt (random)
47      12      AES-GCM nonce (random)
59      N       Ciphertext + GCM auth tag (last 16 bytes)
```

**Header size: 59 bytes.** Everything after is the authenticated ciphertext.

## Decrypting without SpaceCrypt

If SpaceCrypt is no longer available, here is how to decrypt data using any language with AES-GCM and Argon2 libraries:

1. **Decode** the BASE32 string to get the raw binary blob
2. **Read the header** (first 59 bytes) according to the table above
3. **Verify** version=0x01, cipher=0x01 (AES-256-GCM), kdf=0x01 (Argon2id)
4. **Extract** m_cost, t_cost, p_cost (big-endian uint32), salt (32 bytes), nonce (12 bytes)
5. **Derive the key** using Argon2id:
   - Algorithm: Argon2id
   - Version: 0x13
   - Input: passphrase + salt
   - Parameters: m_cost, t_cost, p_cost (as read from header)
   - Output length: 32 bytes (256 bits)
6. **Decrypt** using AES-256-GCM:
   - Key: the 32-byte derived key
   - Nonce: 12 bytes from header
   - Input: everything from offset 59 onward (ciphertext + 16-byte GCM tag)
   - Associated data: none (empty)

### Python example

```python
from base64 import b32decode
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

encoded = "..."  # the BASE32 string from SpaceCrypt
passphrase = b"my-passphrase"

blob = b32decode(encoded)

# Read header
version, cipher, kdf = blob[0], blob[1], blob[2]
m_cost = int.from_bytes(blob[3:7], "big")
t_cost = int.from_bytes(blob[7:11], "big")
p_cost = int.from_bytes(blob[11:15], "big")
salt = blob[15:47]
nonce = blob[47:59]
ciphertext = blob[59:]

# Derive key with Argon2id
key = hash_secret_raw(
    secret=passphrase,
    salt=salt,
    time_cost=t_cost,
    memory_cost=m_cost,
    parallelism=p_cost,
    hash_len=32,
    type=Type.ID,  # Argon2id
)

# Decrypt with AES-256-GCM
plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
print(plaintext.decode("utf-8"))
```

## Algorithm identifiers

### Cipher (byte 1)

| ID | Algorithm |
|----|-----------|
| 0x01 | AES-256-GCM |

### KDF (byte 2)

| ID | Algorithm |
|----|-----------|
| 0x01 | Argon2id v0x13 |

These tables will be extended if new algorithms are added in future versions.

## Security hardening

- **Core dumps** disabled at startup (`setrlimit`)
- **Memory locking** (`mlock`) for passphrase and derived key to prevent swap to disk
- **Automatic zeroing** of sensitive data in memory (`zeroize`)
- **No tool signature** in the output — nothing identifies SpaceCrypt in the encrypted data
