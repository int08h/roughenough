use aws_lc_rs::digest::{SHA384, digest};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use roughenough_common::p384;
use roughenough_protocol::tags::{PublicKey, Signature};
use tracing::{debug, warn};

use crate::seed::{BackendError, SeedBackend};

/// Environment variable choosing which PKCS#11 module library to load.
pub const PKCS11_LIBRARY_ENV: &str = "ROUGHENOUGH_PKCS11_LIBRARY";
/// Environment variable selecting the token slot index; defaults to 0 when unset.
pub const PKCS11_SLOT_ENV: &str = "ROUGHENOUGH_PKCS11_SLOT";
/// Environment variable holding the user PIN for the token.
pub const PKCS11_PIN_ENV: &str = "ROUGHENOUGH_PKCS11_PIN";

pub struct Pkcs11Backend {
    session: Session,
    key_handle: ObjectHandle,
    public_key: PublicKey,
}

impl Pkcs11Backend {
    // The module path, slot, and PIN come from the environment so the server can open this
    // backend from `--seed-backend pkcs11` alone, without backend-specific arguments.
    pub fn from_env() -> Result<Pkcs11Backend, BackendError> {
        let lib_path = std::env::var(PKCS11_LIBRARY_ENV).map_err(|_| {
            BackendError::NotFound(format!(
                "{PKCS11_LIBRARY_ENV} is not set (path to the PKCS#11 module library)"
            ))
        })?;

        let slot_index = match std::env::var(PKCS11_SLOT_ENV) {
            Ok(value) => value.parse::<usize>().map_err(|_| {
                BackendError::NotSupported(format!(
                    "{PKCS11_SLOT_ENV} must be a non-negative integer, found '{value}'"
                ))
            })?,
            Err(_) => 0,
        };

        let pin = std::env::var(PKCS11_PIN_ENV).map_err(|_| {
            BackendError::NotFound(format!(
                "{PKCS11_PIN_ENV} is not set (user PIN for the token)"
            ))
        })?;

        Self::new(&lib_path, slot_index, &pin)
    }

    pub fn new(
        lib_path: &str,
        slot_index: usize,
        auth_pin: &str,
    ) -> Result<Pkcs11Backend, BackendError> {
        debug!("Opening PKCS11 library: {}", lib_path);
        let library = Pkcs11::new(lib_path)?;
        let args = CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK);
        library.initialize(args)?;

        let info = library.get_library_info()?;
        debug!(
            "PKCS11 library: {} {}, version {}",
            info.manufacturer_id(),
            info.library_description(),
            info.library_version(),
        );

        let slot = Self::get_slot(&library, slot_index)?;
        let pin = AuthPin::new(auth_pin.into());
        let session = library.open_ro_session(slot)?;
        session.login(UserType::User, Some(&pin))?;

        let key_handle = Self::get_key_handle(&session)?;
        let public_key_bytes = Self::get_public_key(&session, key_handle)?;
        let public_key = PublicKey::from(public_key_bytes);

        Ok(Self {
            session,
            key_handle,
            public_key,
        })
    }

    fn get_slot(library: &Pkcs11, slot_index: usize) -> Result<Slot, BackendError> {
        let slots = library.get_all_slots()?;
        debug!("Found {} PKCS11 slot(s)", slots.len());

        if slots.is_empty() {
            return Err(BackendError::NotFound(
                "No PKCS11 slots found (not plugged in?)".to_string(),
            ));
        }

        let selected_slot = *slots.get(slot_index).ok_or_else(|| {
            BackendError::NotFound(format!(
                "slot index {slot_index} is out of range ({} slots found)",
                slots.len()
            ))
        })?;

        let info = library.get_slot_info(selected_slot)?;
        debug!("Selected slot: {} {:?}", slot_index, info);

        Ok(selected_slot)
    }

    fn get_key_handle(session: &Session) -> Result<ObjectHandle, BackendError> {
        let template = vec![
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::EC),
            Attribute::EcParams(SECP384R1_PARAMS.to_vec()),
        ];

        let handles = session.find_objects(&template)?;
        debug!("Found {} secp384r1 private key(s)", handles.len());

        if handles.is_empty() {
            return Err(BackendError::NotFound(
                "No secp384r1 (P-384) private key found on the device".to_string(),
            ));
        }

        if handles.len() > 1 {
            warn!(
                "Found {} secp384r1 private key(s), using the first one",
                handles.len()
            );
        }

        // Use the first private key found
        Ok(handles[0])
    }

    // Read once here so a token problem fails startup instead of every later public key lookup
    fn get_public_key(
        session: &Session,
        key_handle: ObjectHandle,
    ) -> Result<[u8; PublicKey::SIZE], BackendError> {
        let point = match Self::ec_point_of(session, key_handle)? {
            Some(point) => point,
            None => Self::ec_point_of_matching_public_key(session, key_handle)?,
        };
        p384_from_ec_point(&point)
    }

    fn ec_point_of(
        session: &Session,
        handle: ObjectHandle,
    ) -> Result<Option<Vec<u8>>, BackendError> {
        let attributes = session.get_attributes(handle, &[AttributeType::EcPoint])?;
        match attributes.into_iter().next() {
            Some(Attribute::EcPoint(point)) if !point.is_empty() => Ok(Some(point)),
            _ => Ok(None),
        }
    }

    /// PKCS#11 defines CKA_EC_POINT for public key objects only. Some tokens also expose it
    /// on the private key; for the rest, the public key object with the same CKA_ID has it.
    fn ec_point_of_matching_public_key(
        session: &Session,
        key_handle: ObjectHandle,
    ) -> Result<Vec<u8>, BackendError> {
        let no_point = || {
            BackendError::NotSupported(
                "token has no EC_POINT for the secp384r1 key: none on the private key, and no \
                 public key object shares its ID"
                    .to_string(),
            )
        };

        let attributes = session.get_attributes(key_handle, &[AttributeType::Id])?;
        let Some(Attribute::Id(id)) = attributes.into_iter().next() else {
            return Err(no_point());
        };

        let template = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(KeyType::EC),
            Attribute::Id(id),
        ];
        let public_handles = session.find_objects(&template)?;
        let public_handle = public_handles.first().ok_or_else(no_point)?;

        Self::ec_point_of(session, *public_handle)?.ok_or_else(no_point)
    }
}

/// DER encoding of the object identifier 1.3.132.0.34 (secp384r1), the CKA_EC_PARAMS value
/// of a P-384 key
const SECP384R1_PARAMS: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// Tokens encode the EC_POINT of a P-384 key as a DER OCTET STRING wrapping the SEC1
/// uncompressed point (`04 61 || 04 || X || Y`) or as the bare 97-byte uncompressed point.
/// Either converts to the protocol's 52-byte encoding.
fn p384_from_ec_point(point: &[u8]) -> Result<[u8; PublicKey::SIZE], BackendError> {
    const DER_OCTET_STRING: u8 = 0x04;
    const POINT_LEN: usize = p384::UNCOMPRESSED_POINT_LEN;

    let uncompressed = match point {
        [DER_OCTET_STRING, length, rest @ ..]
            if usize::from(*length) == POINT_LEN && rest.len() == POINT_LEN =>
        {
            rest
        }
        raw if raw.len() == POINT_LEN => raw,
        other => {
            return Err(BackendError::NotSupported(format!(
                "token returned an unrecognized {}-byte EC_POINT; expected a P-384 \
                 uncompressed point, bare or wrapped in a DER OCTET STRING",
                other.len()
            )));
        }
    };

    p384::public_key_from_uncompressed(uncompressed).map_err(|e| {
        BackendError::NotSupported(format!("token returned an invalid P-384 EC_POINT: {e}"))
    })
}

/// The protocol signature for a token's raw ECDSA output, `r || s` in 48 bytes each. Tokens
/// do not apply the low-s rule, which spec delta 5.3 lets the server apply for them.
fn signature_from_token_output(output: &[u8]) -> Result<Signature, BackendError> {
    let mut fixed: [u8; Signature::SIZE] = output.try_into().map_err(|_| {
        BackendError::NotSupported(format!(
            "token returned a {}-byte signature, expected {}",
            output.len(),
            Signature::SIZE
        ))
    })?;

    p384::normalize_s(&mut fixed);
    Ok(Signature::from(fixed))
}

impl SeedBackend for Pkcs11Backend {
    /// The token, not this process, chooses the ECDSA nonce. A repeated or predictable nonce
    /// reveals the long-term key, so the token's nonce generation is the operator's
    /// responsibility.
    fn sign(&mut self, data: &[u8]) -> Result<Signature, BackendError> {
        debug!("signing {} bytes", data.len());

        // CKM_ECDSA signs a digest the caller supplies, so the SHA-384 is computed here.
        // Every token that offers ECDSA has this mechanism; CKM_ECDSA_SHA384, which hashes
        // on the token, is optional and less widely implemented.
        let message_digest = digest(&SHA384, data);
        let output =
            self.session
                .sign(&Mechanism::Ecdsa, self.key_handle, message_digest.as_ref())?;

        let signature = signature_from_token_output(&output)?;

        // A CERT that clients reject makes every response worthless, so a signature the
        // token got wrong must not leave this function
        let public_key = self.public_key();
        p384::verify(public_key.as_ref(), data, signature.as_ref()).map_err(|e| {
            BackendError::NotSupported(format!("token returned an unusable signature: {e}"))
        })?;
        Ok(signature)
    }

    fn public_key(&self) -> PublicKey {
        self.public_key
    }
}

#[cfg(all(test, feature = "online-pkcs11"))]
mod test {
    use roughenough_common::p384::SCALAR_LEN;
    use roughenough_protocol::util::as_hex;

    use super::*;
    use crate::online::keypair::KeyPair;
    use crate::test_util::{assert_backend_delegates, assert_backend_signs, enable_logging};

    const DEFAULT_SLOT_INDEX: usize = 0;
    const DEFAULT_PIN: &str = "123456";

    fn guess_library_path() -> &'static str {
        if cfg!(target_os = "macos") {
            "/opt/homebrew/Cellar/yubico-piv-tool/2.7.1/lib/libykcs11.2.7.1.dylib"
        } else if cfg!(target_os = "linux") {
            "/usr/lib/x86_64-linux-gnu/libykcs11.so"
        } else {
            panic!("Unsupported platform");
        }
    }

    #[test]
    fn p384_from_ec_point_accepts_der_and_raw() {
        let key = KeyPair::generate();
        let uncompressed = key.uncompressed_public_key();

        let mut der = vec![0x04, 0x61];
        der.extend_from_slice(&uncompressed);
        assert_eq!(
            &p384_from_ec_point(&der).unwrap(),
            key.public_key().as_array()
        );

        assert_eq!(
            &p384_from_ec_point(&uncompressed).unwrap(),
            key.public_key().as_array()
        );
    }

    #[test]
    fn p384_from_ec_point_rejects_other_encodings() {
        let key = KeyPair::generate();
        let uncompressed = key.uncompressed_public_key();

        let mut der_with_trailing = vec![0x04, 0x61];
        der_with_trailing.extend_from_slice(&uncompressed);
        der_with_trailing.push(0);

        let mut wrong_tag = vec![0x05, 0x61];
        wrong_tag.extend_from_slice(&uncompressed);

        // A P-256 point and a 32-byte Edwards key: keys on other curves
        let p256_point = [0x04u8; 65];
        let ed25519_key = [7u8; 32];

        // The compressed form is valid SEC1 but not what tokens return for CKA_EC_POINT
        let public_key = key.public_key();
        let compressed = &public_key.as_ref()[..49];

        let mut off_curve = uncompressed;
        off_curve[96] ^= 1;

        for point in [
            &[][..],
            &uncompressed[..96],
            &der_with_trailing[..],
            &wrong_tag[..],
            &p256_point[..],
            &ed25519_key[..],
            compressed,
            &off_curve[..],
        ] {
            assert!(
                matches!(
                    p384_from_ec_point(point),
                    Err(BackendError::NotSupported(_))
                ),
                "accepted a {}-byte EC_POINT",
                point.len()
            );
        }
    }

    #[test]
    fn high_s_token_output_is_normalized() {
        let key = KeyPair::generate();
        let message = b"delegation";
        let public_key = key.public_key();
        let low = *key.sign(message).as_array();
        let mut high = low;
        p384::negate_s(&mut high);
        assert!(p384::verify(public_key.as_ref(), message, &high).is_err());

        let from_high = signature_from_token_output(&high).unwrap();
        let from_low = signature_from_token_output(&low).unwrap();

        assert_eq!(from_high.as_array(), &low);
        assert_eq!(from_low.as_array(), &low);
        assert_eq!(
            p384::verify(public_key.as_ref(), message, from_high.as_ref()),
            Ok(())
        );
    }

    #[test]
    fn token_output_of_the_wrong_length_is_rejected() {
        // 64 bytes is what a P-256 or Ed25519 key would produce
        for length in [0, 64, 2 * SCALAR_LEN - 1, 2 * SCALAR_LEN + 1] {
            assert!(
                matches!(
                    signature_from_token_output(&vec![1u8; length]),
                    Err(BackendError::NotSupported(_))
                ),
                "accepted a {length}-byte signature"
            );
        }
    }

    #[test]
    #[ignore = "requires a YubiKey"]
    fn open_device() {
        enable_logging();

        let library_path = guess_library_path();
        let p = Pkcs11Backend::new(library_path, DEFAULT_SLOT_INDEX, DEFAULT_PIN).unwrap();
        println!("{}", as_hex(p.public_key().as_ref()));
    }

    /// Runs against any token named by the backend's environment variables, for example a
    /// SoftHSM2 token holding a secp384r1 key
    #[test]
    #[ignore = "requires a PKCS#11 token configured through the ROUGHENOUGH_PKCS11_* variables"]
    fn token_signature_verifies() {
        enable_logging();

        let mut backend = Pkcs11Backend::from_env().unwrap();
        println!(
            "token public key: {}",
            as_hex(backend.public_key().as_ref())
        );
        assert_backend_signs(&mut backend);
        assert_backend_delegates(Box::new(backend));
    }
}
