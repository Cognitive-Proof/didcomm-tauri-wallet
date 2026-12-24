//! Android's Keystore for the wallet. [`Keystore`] is two things:
//!
//! - the [`KeyChip`](owt_holder::KeyChip) of credential keys. They are made in the phone's secure hardware, if it has any, and
//!   sign only after the person approved it by fingerprint, face or screen lock. One approval is good for
//!   the signatures of the next 10 seconds: an issuer that gives several copies of a credential needs one for each.
//! - the [`KeyStore`](owt_holder::KeyStore) of the wallet file's key: kept in the app's private files, encrypted with a key that
//!   doesn't leave the Keystore. That one asks for no approval, as desktop keychains don't.
//!
//! On other systems this is empty. The Kotlin side is in `android/`; the page can't call it.

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::{init, Keystore};
