//!
//! Implements persistent objects for encryption/decryption which can be given a
//! password once, validate it, and then used an indefinite number of times
//!

use anyhow::{Result, anyhow};

/// An object which can encrypt and decrypt objects using a password given
/// during construction
#[derive(Clone)]
pub struct PersistCrypt {
    /// The hashed password
    password: Vec<u8>,
}

impl PersistCrypt {
    /// Constructs a new crypt object using the given password
    ///
    /// # Parameters
    ///
    /// password: The password to use
    ///
    /// obfuscator: A potentially publically known, random unique sequence to
    /// ensure that the password does not hash to the same value for all
    /// implementations
    pub fn new(password: &[u8], obfuscator: &[u8]) -> Self {
        // Obfuscate the password
        let default_obfuscator = [0];
        let obfuscator = if obfuscator.is_empty() {
            &default_obfuscator
        } else {
            obfuscator
        };

        let password = password
            .iter()
            .zip(obfuscator.iter().cycle())
            .map(|(a, b)| a ^ b)
            .collect::<Vec<_>>();

        // Hash the password to ensure it cannot be read from memory
        let password = blake3::hash(&password).as_slice().to_vec();

        return Self { password };
    }

    /// Constructs a new crypt object while making sure the password is correct,
    /// checks correctness by making sure the checksum is correct
    ///
    /// # Parameters
    ///
    /// password: The password to use
    ///
    /// obfuscator: A potentially publically known, random unique sequence to
    /// ensure that the password does not hash to the same value for all
    /// implementations
    ///
    /// checksum: The checksum to check against
    pub fn new_checked(password: &[u8], obfuscator: &[u8], checksum: &[u8]) -> Option<Self> {
        let crypt = Self::new(password, obfuscator);

        return if crypt.checksum() != checksum {
            None
        } else {
            Some(crypt)
        };
    }

    /// Constructs a new crypt object using the given password
    ///
    /// # Parameters
    ///
    /// password: The password to use
    ///
    /// obfuscator: A potentially publically known, random unique sequence to
    /// ensure that the password does not hash to the same value for all
    /// implementations
    pub fn from_str(password: &str, obfuscator: &[u8]) -> Self {
        let password = password.bytes().collect::<Vec<_>>();

        return Self::new(&password, obfuscator);
    }

    /// Constructs a new crypt object while making sure the password is correct,
    /// checks correctness by making sure the checksum is correct
    ///
    /// # Parameters
    ///
    /// password: The password to use
    ///
    /// obfuscator: A potentially publically known, random unique sequence to
    /// ensure that the password does not hash to the same value for all
    /// implementations
    ///
    /// checksum: The checksum to check against
    pub fn from_str_checked(password: &str, obfuscator: &[u8], checksum: &[u8]) -> Option<Self> {
        let password = password.bytes().collect::<Vec<_>>();

        return Self::new_checked(&password, obfuscator, checksum);
    }

    /// Computes the checksum for the password, used to check if a later
    /// password is identical to this one
    pub fn checksum(&self) -> Vec<u8> {
        return blake3::hash(&self.password).as_slice().to_vec();
    }

    /// Encrypts some input data
    ///
    /// # Parameters
    ///
    /// data: The data to encrypt
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        return simple_crypt::encrypt(data, &self.password);
    }

    /// Decrypts some input data
    ///
    /// # Parameters
    ///
    /// data: The data to decrypt
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        return simple_crypt::decrypt(data, &self.password);
    }

    /// Encrypts some input data
    ///
    /// # Parameters
    ///
    /// data: The data to encrypt
    pub fn encrypt_str(&self, data: &str) -> Result<Vec<u8>> {
        let data = data.bytes().collect::<Vec<_>>();

        return simple_crypt::encrypt(&data, &self.password);
    }

    /// Decrypts some input data
    ///
    /// # Parameters
    ///
    /// data: The data to decrypt
    pub fn decrypt_str(&self, data: &[u8]) -> Result<String> {
        let decrypt = simple_crypt::decrypt(data, &self.password)?;

        return match String::from_utf8(decrypt) {
            Ok(s) => Ok(s),
            Err(e) => Err(anyhow!("Invalid decrypted string: {}", e)),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscator() {
        let obfuscator = [0, 1, 2, 3];
        let password = "Test";
        let crypt = PersistCrypt::from_str(password, &obfuscator);
        let checksum = crypt.checksum();

        let obfuscator2 = [1, 1, 2, 3];
        let crypt2 = PersistCrypt::from_str(password, &obfuscator2);
        let checksum2 = crypt2.checksum();
        assert_ne!(checksum, checksum2);
    }

    #[test]
    fn checked_valid() {
        let obfuscator = [0, 1, 2, 3];
        let password = "Test";
        let crypt = PersistCrypt::from_str(password, &obfuscator);
        let checksum = crypt.checksum();

        let password2 = "Test";
        assert!(PersistCrypt::from_str_checked(password2, &obfuscator, &checksum).is_some());
    }

    #[test]
    fn checked_invalid() {
        let obfuscator = [0, 1, 2, 3];
        let password = "Test";
        let crypt = PersistCrypt::from_str(password, &obfuscator);
        let checksum = crypt.checksum();

        let password2 = "Wrong";
        assert!(PersistCrypt::from_str_checked(password2, &obfuscator, &checksum).is_none())
    }

    #[test]
    fn roundtrip_valid() {
        let obfuscator = [0, 1, 2, 3];
        let password = "Test";
        let data = "Data";
        let crypt = PersistCrypt::from_str(password, &obfuscator);
        let encrypted = crypt.encrypt_str(data).unwrap();

        let password2 = "Test";
        let crypt2 = PersistCrypt::from_str(password2, &obfuscator);
        let decrypted = crypt2.decrypt_str(&encrypted).unwrap();

        assert_eq!(&decrypted, data);
    }

    #[test]
    fn roundtrip_invalid() {
        let obfuscator = [0, 1, 2, 3];
        let password = "Test";
        let data = "Data";
        let crypt = PersistCrypt::from_str(password, &obfuscator);
        let encrypted = crypt.encrypt_str(data).unwrap();

        let password2 = "Wrong";
        let crypt2 = PersistCrypt::from_str(password2, &obfuscator);
        crypt2.decrypt_str(&encrypted).unwrap_err();
    }
}
