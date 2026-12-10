//! This build script enables the `read_buf` language feature only for Rust
//! Nightly, and tells the ring provider whether its `ring` has
//! `LessSafeKey::seal_separate_scatter`.
//!
//! See the comment in lib.rs to understand why we need `read_buf`.

fn main() {
    read_buf();
    ring_separate_scatter();
}

#[cfg_attr(feature = "read_buf", rustversion::not(nightly))]
fn read_buf() {}

#[cfg(feature = "read_buf")]
#[rustversion::nightly]
fn read_buf() {
    println!("cargo:rustc-cfg=read_buf");
}

/// With the `ring-scatter-seal` feature, set `cfg(ring_separate_scatter)` when the
/// `ring` in the build says it has `LessSafeKey::seal_separate_scatter`. ring
/// 0.17 on crates.io does not have it. A `ring` that does prints
/// `cargo:separate_scatter=1` from its build script, which cargo passes to this
/// script as `DEP_RING_CORE_<version>_SEPARATE_SCATTER`, `<version>` being part
/// of ring's `links` name. Without that variable the ring provider seals by
/// copying the plaintext into the record buffer, as without the feature, so
/// `--all-features` builds against crates.io ring.
fn ring_separate_scatter() {
    if std::env::var_os("CARGO_FEATURE_RING_SCATTER_SEAL").is_none() {
        return;
    }
    let advertised = std::env::vars_os().any(|(name, _)| {
        name.to_str().is_some_and(|name| {
            name.starts_with("DEP_RING_CORE_") && name.ends_with("_SEPARATE_SCATTER")
        })
    });
    if advertised {
        println!("cargo:rustc-cfg=ring_separate_scatter");
    }
}
