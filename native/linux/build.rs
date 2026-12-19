fn main() {
    println!("cargo:rerun-if-changed=key.c");
    cc::Build::new().file("key.c").compile("surface_key");
    println!("cargo:rustc-link-lib=fido2");
}
