// Apply the user's choice before first paint, including in the offline WebView.
try {
  if (localStorage.getItem("rfs-theme") === "light") {
    document.documentElement.dataset.theme = "light";
    document.querySelector('meta[name="color-scheme"]').content = "light";
    document.querySelector('meta[name="theme-color"]').content = "#F5F7F9";
  }
} catch {
  // The default dark palette also works when storage is unavailable.
}
