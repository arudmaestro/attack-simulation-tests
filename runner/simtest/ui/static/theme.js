// Runs before the page is drawn, so that it does not flash in the wrong theme.
(() => {
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const apply = () => {
    let chosen = null;
    try { chosen = localStorage.getItem("simtest-theme"); } catch { /* storage is off: follow the system */ }
    document.documentElement.dataset.theme = chosen === "light" || chosen === "dark" ? chosen : dark.matches ? "dark" : "light";
  };
  dark.addEventListener("change", apply);
  window.applyTheme = apply;
  apply();
})();
