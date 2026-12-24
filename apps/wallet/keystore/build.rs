fn main() {
    // No commands: the page has no way to ask for keys or signatures
    tauri_plugin::Builder::new(&[]).android_path("android").build();
}
