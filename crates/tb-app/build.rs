//! Embed the Windows application manifest (UAC `requireAdministrator` + PerMonitorV2 DPI)
//! and the application icon. `embed-resource` is a no-op on non-Windows targets.

fn main() {
    println!("cargo:rerun-if-changed=trackbane-ui.rc");
    println!("cargo:rerun-if-changed=trackbane-ui.manifest");
    println!("cargo:rerun-if-changed=trackbane.ico");

    // The MSVC linker embeds its own default manifest (resource MANIFEST/1) unless told not to,
    // which collides with the manifest resource compiled from the .rc file. Our manifest replaces
    // the default one, so disable the linker-generated manifest.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/MANIFEST:NO");
    }

    if let Err(err) =
        embed_resource::compile("trackbane-ui.rc", embed_resource::NONE).manifest_optional()
    {
        println!("cargo:warning=cannot embed Windows resources: {err:?}");
    }
}
