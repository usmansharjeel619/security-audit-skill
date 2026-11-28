# Cryptography and key management

Maps to: OWASP A02 (Cryptographic Failures), ASVS V6, MASVS-CRYPTO, CWE-327/328/329/330/321/326/759/916/295.

Principle: use well-reviewed libraries and high-level APIs; never design primitives or protocols. Review **choices,
parameters and key handling**, not maths.

## Checklist

- **Randomness:** security-relevant values (tokens, OTPs, session IDs, salts, IVs, passwords, keys) come from a CSPRNG (`crypto.randomBytes/randomInt`, `secrets`, `SecureRandom`, `getrandom`), never `Math.random`, `rand()`, timestamps or UUID v1/v4 used as a secret (v4 is random but not meant as a bearer secret by itself unless from a CSPRNG).
- **Password hashing:** Argon2id / scrypt / bcrypt / PBKDF2 (see 12). Not MD5, SHA-1, SHA-256 alone, unsalted or fast hashes.
- **Symmetric encryption:** AES-256-GCM, ChaCha20-Poly1305 (authenticated). **Nonce/IV unique per key and message** (random 96-bit for GCM with key rotation limits; never reuse). No ECB, no unauthenticated CBC/CTR without a MAC, no home-made XOR, no DES/3DES/RC4/Blowfish. Check the auth tag is verified and failures abort. Additional authenticated data (AAD) binds context (user ID, record ID) where it prevents swapping ciphertexts.
- **Asymmetric/signatures:** RSA ≥ 2048 (3072 preferred) with OAEP/PSS; ECDSA P-256+/Ed25519; no PKCS#1 v1.5 encryption; signature verification is mandatory and checks the algorithm (see JWT in 12).
- **Hashing/MAC:** SHA-256+/SHA-3/BLAKE2; HMAC for message authentication; constant-time comparison; never `hash(secret + message)`.
- **Key derivation:** HKDF for key material, Argon2/scrypt/PBKDF2 for passwords; unique salts; context labels.
- **Key management:** keys not in source or images; stored in a secret manager/KMS/HSM or protected files (0600, owned by the service user); separate keys per purpose and environment; documented rotation and **key-versioning in ciphertext** so rotation does not strand data; backup of keys separate from backup of data; a lost key means lost data: is that tested? Envelope encryption for large data. Derive per-user keys? Where does the master key live relative to the data (same disk = weak at-rest protection)?
- **Encryption at rest:** what is encrypted (field level, volume, backup), what is not, who can read plaintext (admins, DB users, logs, search indexes, caches, analytics); what threat does it address (stolen disk/backup vs. compromised app). Do not call server-side encryption "end-to-end".
- **Encryption in transit:** TLS 1.2+ (1.3 preferred) everywhere including internal hops that cross networks, databases, Redis, message queues, AI provider calls; valid certificates; HSTS (18); no `rejectUnauthorized:false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, `InsecureSkipVerify`, trust-all `TrustManager`/`HostnameVerifier`, or ATS exceptions (`NSAllowsArbitraryLoads`); certificate pinning on mobile for high-value apps with a rotation plan (see 19).
- **E2EE claims:** if the product claims end-to-end encryption, verify keys are generated and kept only on devices and the server cannot decrypt; otherwise the claim is a finding (misleading, and a trust/legal risk).
- **Tokens/signatures:** HMAC secrets ≥ 256 bits; webhook signature verification with timing-safe compare and timestamp tolerance; replay protection (nonce/timestamp).
- **Deprecated/weak:** MD5/SHA-1 for security, RSA-1024, TLS 1.0/1.1, SSLv3, static IVs, hard-coded keys/IVs/salts, "obfuscation" treated as encryption (base64, XOR), custom crypto, `crypto.createCipher` (deprecated, no IV).
- **Side channels you can see in code:** early-exit comparisons, error messages that differ for padding vs MAC, user enumeration through timing.
- **Randomised testing keys:** test keys/IVs left in production paths.
- **Mobile/desktop:** keys in Keychain/Keystore/secure enclave, not in preferences or code; biometric-bound keys where useful; no keys derived only from device identifiers.

## How to review

grep: `createCipher`, `createHash('md5'|'sha1')`, `Math.random`, `aes-128-ecb`, `-cbc`, `rejectUnauthorized`, `verify=False`, `TrustManager`, `alg`, `HS256` with short secrets, `iv =` constants, `salt =` constants, `secret =`, `base64` used as "encryption", `.pem`, `BEGIN`.
Read the whole encryption module once: key source, nonce generation, format (version byte, nonce, ciphertext, tag), failure behaviour, rotation.

## Fix and regression tests

Replace primitives with AEAD from a vetted library; add a version byte and key id; unit tests: round-trip, tamper
detection (flip a byte → decrypt fails), nonce uniqueness over N encryptions, wrong-key failure, rotation (old
ciphertext still decrypts), timing-safe compare used; CI check that TLS verification flags are not disabled.
