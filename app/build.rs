use std::fs;
use std::path::Path;

// Keep one copy of the shared artwork and fonts in Git. Tauri embeds only this
// list, so the desktop app and its documentation can both work offline.
const DESKTOP: &[&str] = &["app.js", "app.css", "index.html"];
const SHARED: &[&str] = &[
    "icon.svg",
    "assets/appearance.js",
    "assets/rfs.css",
    "assets/rfs-components.css",
    "assets/rfs-fonts.css",
    "assets/rfs-icons.svg",
    "assets/rfs-motion.js",
    "assets/afterglow-dark-static.png",
    "assets/afterglow-light-static.png",
    "assets/fonts/albert-sans-latin-ext.woff2",
    "assets/fonts/albert-sans-latin.woff2",
    "assets/fonts/azeret-mono-latin-ext.woff2",
    "assets/fonts/azeret-mono-latin.woff2",
    "assets/fonts/big-shoulders-stencil-latin-ext.woff2",
    "assets/fonts/big-shoulders-stencil-latin.woff2",
    "assets/fonts/OFL.txt",
];

fn check_contents(root: &Path, dir: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            check_contents(root, &path)?;
        } else {
            let relative = path.strip_prefix(root).unwrap();
            assert!(
                kind.is_file()
                    && DESKTOP
                        .iter()
                        .chain(SHARED)
                        .any(|p| relative == Path::new(p)),
                "Unexpected file in the generated desktop folder: {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let root = Path::new("gen/frontend");
    fs::create_dir_all(root)?;
    check_contents(root, root)?;
    for (dir, names) in [("../ui", DESKTOP), ("../docs", SHARED)] {
        for name in names {
            let source = Path::new(dir).join(name);
            println!("cargo:rerun-if-changed={}", source.display());
            let file = root.join(name);
            let content = fs::read(&source)?;
            if fs::read(&file).ok().as_ref() != Some(&content) {
                fs::create_dir_all(file.parent().unwrap())?;
                fs::write(file, content)?;
            }
        }
    }
    println!("cargo:rerun-if-changed=icons/icon.ico");
    tauri_build::build();
    Ok(())
}
