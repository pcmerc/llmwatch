// Applied in <head> before first paint (no flash of the wrong theme). Strict CSP: external file, no inline script.
// Choice: "system" (default, follows the OS live via CSS), "light" or "dark". Stored per browser.
"use strict";
(function () {
  var KEY = "llmwatch-theme";
  function read() { try { return localStorage.getItem(KEY) || "system"; } catch (e) { return "system"; } }
  function apply(t) {
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
    else document.documentElement.removeAttribute("data-theme");
  }
  apply(read());
  window.lwTheme = {
    get: read,
    set: function (t) {
      t = (t === "light" || t === "dark") ? t : "system";
      try { localStorage.setItem(KEY, t); } catch (e) { /* storage unavailable: applies for this page only */ }
      apply(t);
    },
  };
})();
