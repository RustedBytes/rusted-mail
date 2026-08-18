//! Android native-library packaging for Rusted Mail.
//!
//! This crate is the final packaging layer in the Rusted Mail workspace. It
//! links the JNI adapter and produces a `cdylib` named `mail_jni`, which Android
//! packages as `libmail_jni.so`. The target name is intentionally independent
//! of the Cargo package name so existing Kotlin code can continue to load it
//! with `System.loadLibrary("mail_jni")`.
//!
//! # Building
//!
//! Build the package for each Android ABI required by the application. For
//! example, with an Android Rust target and linker configured:
//!
//! ```text
//! cargo build --release --package rusted-mail-android \
//!     --target aarch64-linux-android
//! ```
//!
//! Copy the resulting shared library into the matching Android `jniLibs` ABI
//! directory. The workspace's `scripts/build-android.sh` script automates the
//! supported target matrix.
//!
//! # Features
//!
//! `turso-native-sync`, `crypto-openpgp`, and `crypto-smime` are forwarded
//! through `rusted-mail-jni` to the engine. No optional feature is enabled by
//! default.
//!
//! This package has no Rust-facing API. Its re-exported JNI symbols exist only
//! to ensure the native entry points are retained in the final shared library.

#![warn(missing_docs)]
#![warn(rustdoc::broken_intra_doc_links)]

#[doc(hidden)]
#[allow(unused_imports)]
pub use rusted_mail_jni::*;
