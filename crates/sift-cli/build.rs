fn main() {
    #[cfg(windows)]
    {
        let icon = "../../app/icons/icon.ico";
        println!("cargo:rerun-if-changed={icon}");
        tauri_winres::WindowsResource::new()
            .set_icon(icon)
            .set("ProductName", "Disk Sift")
            .set("FileDescription", "Disk Sift command line")
            .set("OriginalFilename", "disk-sift-cli.exe")
            .set("CompanyName", "Real-Fruit-Snacks")
            .set("LegalCopyright", "Copyright (c) 2026 Real-Fruit-Snacks")
            .compile()
            .expect("Could not embed the Disk Sift icon");
    }
}
