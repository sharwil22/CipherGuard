# SecureVault — C++ File Encryption & Key Management System

A command-line file encryption tool built in modern C++ that demonstrates
core concepts behind enterprise data-security products: key management,
symmetric encryption, role-based access control, activity logging, and
multithreaded batch processing.

## Why this project

This was built to mirror the architecture of real cybersecurity products
(HSM + KMS + Encryption + Access Control + Activity Monitoring) at a
small, understandable scale using only the C++ Standard Library —
no external dependencies required.

| Layer in this project        | Real-world analogue                          |
|-------------------------------|-----------------------------------------------|
| `KeyManager`                  | Key Management System (KMS)                   |
| `FileEncryptor`                | Encryption engine                              |
| `AccessControl` + `User`       | Role-based Authentication / Access Control     |
| `Logger`                       | Database/Activity Monitoring (DAM)             |
| `TaskQueue` + `std::thread`    | Multithreaded batch processing                 |

## Features

- **Key generation & storage** — each file gets its own randomly
  generated key, persisted to disk and reloaded across runs.
- **File encryption/decryption** — a byte-level XOR stream cipher
  (see note below on why XOR, not AES).
- **Role-based access control** — three roles (`VIEWER`, `OPERATOR`,
  `ADMIN`); only `OPERATOR` and above can encrypt/decrypt files.
- **Activity logging** — every action (login attempts, encrypt,
  decrypt, access denials) is timestamped and written to a log file.
- **Multithreaded batch encryption** — encrypt many files in parallel
  using a thread pool pulling from a shared, mutex-protected queue.

## Architecture / Skills Demonstrated

- **OOP**: separate classes with single responsibilities (`Vault` composes
  `KeyManager`, `AccessControl`, `Logger`, `FileEncryptor`)
- **STL**: `unordered_map` (key store, user store), `queue` (task queue),
  `vector` (batch file lists), `optional` (safe queue pops)
- **Multithreading**: `std::thread`, `std::mutex`, `std::lock_guard` for
  thread-safe access to shared state (key store, user store, logs, queue)
- **File I/O**: binary file streams for reading/writing encrypted content
- **Modern C++ (C++17)**: `std::filesystem`, `std::optional`, lambdas

## Why XOR instead of AES?

This project intentionally implements a simple XOR stream cipher rather
than pulling in a crypto library like OpenSSL, so the *entire* pipeline —
key generation, key storage, byte-level processing, file I/O — is visible
and understandable in plain C++ with no external dependencies. It is a
teaching/portfolio implementation, not production-grade cryptography.

**A natural next step** (mentioned deliberately as a talking point) would
be swapping `FileEncryptor::xorProcess` for AES-256-GCM via OpenSSL's
`libcrypto`, which is what real HSM/KMS products actually use under the
hood.

## Build & Run (Linux)

```bash
make          # compiles to ./securevault
make run      # compiles (if needed) and runs
make clean    # removes binary, keys, logs, and vault contents
```

## Example session

```
1. Register user
2. Encrypt a file
3. Decrypt a file
4. Batch-encrypt multiple files (multithreaded)
5. View recent activity log
6. Switch current user
7. Exit
```

1. Register a user with `OPERATOR` or `ADMIN` access.
2. Switch to that user (option 6).
3. Encrypt a file — a key is generated, stored, and the file is written
   to `vault_files/<name>.enc`.
4. Decrypt it back using the same file id — output matches the original
   byte-for-byte.
5. Try switching to a `VIEWER`-level user and attempting to encrypt —
   access is denied and the denial is logged.

## Project Structure

```
SecureVault/
├── include/
│   ├── User.h            # user identity + access level
│   ├── AccessControl.h   # RBAC enforcement
│   ├── KeyManager.h       # key generation, storage, retrieval
│   ├── FileEncryptor.h    # XOR stream cipher
│   ├── Logger.h           # thread-safe activity logging
│   ├── TaskQueue.h        # thread-safe queue for batch jobs
│   └── Vault.h             # orchestrates everything above
├── src/
│   └── main.cpp            # CLI entry point
├── keys/                    # persisted key store (generated at runtime)
├── logs/                    # activity log (generated at runtime)
├── vault_files/              # encrypted output files (generated at runtime)
├── Makefile
└── README.md
```

## Possible Extensions

- Swap XOR for AES-256 via OpenSSL
- Add a client-server mode over TCP sockets (networking practice)
- Add password-based login instead of trusted username switching
- Export logs in JSON for easier parsing/analysis
