# Persist-Crypt

This crate implements persistent objects for encryption/decryption which can be given a
password once, validate it, and then used an indefinite number of times.

To create an cryptography object it must be supplied with a password, either a string or a slice of bytes, and an obfuscation byte slice. Optionally it can also be given a checksum to check that the password is correct.

It works by using XOR between the password bytes and the obfuscation bytes repeated to the correct length, then the result is hashed to ensure the raw password is not saved anywhere, not even in memory. If a checksum is also supplied then the object is only created if the hash of the hashed password is equal to the checksum.

Any encryption/decryption is performed using the hashed password as the key.

## Examples

Simple setup of crypt struct and encryption/decryption

```rust
use persist_crypt::PersistCrypt;

let obfuscator = [121, 78, 12, 228];
let password = "Password";
let message = "Test message";

let crypt = PersistCrypt::from_str(password, &obfuscator);
let encrypted = crypt.encrypt_str(message).unwrap();
let decrypted = crypt.decrypt_str(&encrypted).unwrap();

assert_eq!(message, decrypted);
```

## Changelog

### Version 0.1.2

- Updated dependencies

### Version 0.1.1

- Added repository field in Cargo.toml
