// SPDX-License-Identifier: Apache-2.0
/*
 * Kipu interface script: theme toggle, copy-to-clipboard buttons and closing of open menus.
 * Vanilla JavaScript, same-origin, loaded from <head> without defer so a stored
 * theme is applied before the first paint. Events are delegated from document,
 * so no inline handler is needed.
 */
(function () {
  "use strict";

  var STORAGE_KEY = "kipu-theme";
  var COPIED_MS = 1500;
  var root = document.documentElement;
  var timers = new WeakMap();

  function readStored() {
    try {
      var value = window.localStorage.getItem(STORAGE_KEY);
      return value === "light" || value === "dark" ? value : null;
    } catch (err) {
      return null;
    }
  }

  function writeStored(value) {
    try {
      window.localStorage.setItem(STORAGE_KEY, value);
    } catch (err) {
      // Storage is blocked: the choice still applies for this page view.
    }
  }

  function systemTheme() {
    var query = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
    return query && query.matches ? "dark" : "light";
  }

  function currentTheme() {
    return root.getAttribute("data-theme") || systemTheme();
  }

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
  }

  function toggleTheme() {
    var next = currentTheme() === "dark" ? "light" : "dark";
    applyTheme(next);
    writeStored(next);
  }

  function restoreAfterDelay(button, restore) {
    window.clearTimeout(timers.get(button));
    timers.set(
      button,
      window.setTimeout(function () {
        restore();
        timers.delete(button);
      }, COPIED_MS)
    );
  }

  function showCopied(button) {
    button.setAttribute("data-copied", "");
    restoreAfterDelay(button, function () {
      button.removeAttribute("data-copied");
    });
  }

  function showCodeCopied(button) {
    button.textContent = "Copied";
    restoreAfterDelay(button, function () {
      button.textContent = "Copy";
    });
  }

  function copyText(button) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) {
      return;
    }
    var text = button.getAttribute("data-copy") || "";
    navigator.clipboard.writeText(text).then(
      function () {
        showCopied(button);
      },
      function () {
        // Permission denied or no focus: leave the button unchanged.
      }
    );
  }

  function copyCodeBlock(button) {
    var pre = button.nextElementSibling;
    if (!pre || pre.tagName !== "PRE" || !navigator.clipboard || !navigator.clipboard.writeText) {
      return;
    }
    navigator.clipboard.writeText(pre.textContent || "").then(
      function () {
        showCodeCopied(button);
      },
      function () {
        // Permission denied or no focus: leave the button unchanged.
      }
    );
  }

  function closestMatch(event, selector) {
    var target = event.target;
    if (!target || typeof target.closest !== "function") {
      return null;
    }
    return target.closest(selector);
  }

  function closeMenus(except) {
    var open = document.querySelectorAll("details.menu[open]");
    for (var i = 0; i < open.length; i += 1) {
      if (open[i] !== except) {
        open[i].removeAttribute("open");
      }
    }
  }

  function onKeydown(event) {
    if (event.key === "Escape") {
      closeMenus(null);
    }
  }

  function onClick(event) {
    closeMenus(closestMatch(event, "details.menu"));
    var toggle = closestMatch(event, "[data-theme-toggle]");
    if (toggle) {
      toggleTheme();
      return;
    }
    var copy = closestMatch(event, "[data-copy]");
    if (copy) {
      copyText(copy);
      return;
    }
    var codeCopy = closestMatch(event, ".copy-code");
    if (codeCopy) {
      copyCodeBlock(codeCopy);
    }
  }

  var stored = readStored();
  if (stored) {
    applyTheme(stored);
  }
  document.addEventListener("click", onClick);
  document.addEventListener("keydown", onKeydown);
})();
