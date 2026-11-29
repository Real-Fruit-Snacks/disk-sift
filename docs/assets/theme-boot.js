// Applies the saved theme before first paint. Dark (LX 263) is the default;
// light (LX 512) is opt-in and remembered.
try {
  var saved = localStorage.getItem("rfs-theme");
  if (saved === "light") {
    document.querySelector('meta[name="color-scheme"]').content = "light";
    document.querySelector('meta[name="theme-color"]').content = "#f5f7f9";
  }
} catch (e) {}
