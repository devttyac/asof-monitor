(function () {
  "use strict";

  var STORAGE_KEY = "asof-theme";
  var DARK_QUERY = "(prefers-color-scheme: dark)";

  function isValidTheme(value) {
    return value === "light" || value === "dark";
  }

  function readSavedTheme() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY);
      return isValidTheme(saved) ? saved : null;
    } catch (_err) {
      return null;
    }
  }

  function saveTheme(theme) {
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch (_err) {
      // Storage may be disabled or blocked; still apply theme in memory.
    }
  }

  function getSystemTheme() {
    try {
      if (window.matchMedia && window.matchMedia(DARK_QUERY).matches) {
        return "dark";
      }
    } catch (_err) {
      // Fall back to light if matchMedia is unavailable.
    }
    return "light";
  }

  function updateButtons(activeTheme) {
    var buttons = document.querySelectorAll("[data-theme-set]");
    for (var i = 0; i < buttons.length; i += 1) {
      var btn = buttons[i];
      var target = btn.getAttribute("data-theme-set");
      btn.setAttribute("aria-pressed", target === activeTheme ? "true" : "false");
    }
  }

  function applyTheme(theme) {
    var resolved = isValidTheme(theme) ? theme : getSystemTheme();
    document.documentElement.setAttribute("data-theme", resolved);
    updateButtons(resolved);
    return resolved;
  }

  function init() {
    var currentAttr = document.documentElement.getAttribute("data-theme");
    var saved = readSavedTheme();
    var initial = saved || (isValidTheme(currentAttr) ? currentAttr : getSystemTheme());
    applyTheme(initial);

    var buttons = document.querySelectorAll("[data-theme-set]");
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].addEventListener("click", function (event) {
        var nextTheme = event.currentTarget.getAttribute("data-theme-set");
        if (!isValidTheme(nextTheme)) {
          return;
        }
        saveTheme(nextTheme);
        applyTheme(nextTheme);
      });
    }

    if (window.matchMedia) {
      var mql = window.matchMedia(DARK_QUERY);
      var handleSchemeChange = function () {
        if (!readSavedTheme()) {
          applyTheme(mql.matches ? "dark" : "light");
        }
      };
      if (typeof mql.addEventListener === "function") {
        mql.addEventListener("change", handleSchemeChange);
      } else if (typeof mql.addListener === "function") {
        mql.addListener(handleSchemeChange);
      }
    }

    window.addEventListener("storage", function (event) {
      if (event.key !== STORAGE_KEY) {
        return;
      }
      if (isValidTheme(event.newValue)) {
        applyTheme(event.newValue);
      } else {
        applyTheme(getSystemTheme());
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
