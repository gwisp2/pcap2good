//! Embeds `icon.png` as the Windows executable icon.

use std::env;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::PathBuf;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let icon_png = manifest_dir.join("icon.png");
    println!("cargo:rerun-if-changed={}", icon_png.display());

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());

    // Wrap the PNG in an ICO for the executable resource, keeping icon.png as
    // the single source for both the window and executable icons.
    let png = File::open(&icon_png).expect("failed to open icon.png");
    let image = ico::IconImage::read_png(BufReader::new(png)).expect("failed to decode icon.png");
    let mut icon_dir = ico::IconDir::new(ico::ResourceType::Icon);
    icon_dir.add_entry(
        ico::IconDirEntry::encode(&image).expect("failed to encode icon.png as an ICO image"),
    );
    let ico_path = out_dir.join("icon.ico");
    icon_dir
        .write(File::create(&ico_path).expect("failed to create temporary icon.ico"))
        .expect("failed to write temporary icon.ico");

    // RC treats backslashes in strings as escapes, so use forward slashes in
    // the absolute path to the generated icon.
    let ico_for_rc = ico_path.to_string_lossy().replace('\\', "/");
    let rc_path = out_dir.join("icon.rc");
    fs::write(&rc_path, format!("1 ICON \"{ico_for_rc}\"\n"))
        .expect("failed to write temporary icon.rc");

    embed_resource::compile(&rc_path, embed_resource::NONE)
        .manifest_optional()
        .expect("failed to embed Windows icon resource");
}
