// SPDX-License-Identifier: Apache-2.0
/*
 * Live search for the landing page and the Models view. Without this script the search form is
 * an ordinary GET form: Enter opens /models?q=... . With it, typing (after a short pause) or
 * Enter asks the server for the same page and swaps in the parts marked data-live, so the list
 * (and, on the Models view, the sidebar counts) follow the text without a reload.
 * The server escapes everything it sends; this script only moves its elements, never builds
 * markup from text.
 */
(function () {
  "use strict";

  var PAUSE_MS = 250;
  var form = document.querySelector("form[data-live-search]");
  var input = form && form.querySelector("input[type=search]");
  if (!form || !input || !window.fetch || !window.URLSearchParams || !window.DOMParser) {
    return;
  }
  var onModelsPage = window.location.pathname === "/models";
  var targets = Array.prototype.slice.call(document.querySelectorAll("[data-live]"));
  var title = document.querySelector("[data-live-title]");
  var firstTitle = title ? title.textContent : "";
  var firstContent = {};
  targets.forEach(function (el) {
    firstContent[el.getAttribute("data-live")] = Array.prototype.slice.call(el.childNodes);
  });
  var timer = 0;
  var pending = null;

  function params() {
    var out = new URLSearchParams();
    new FormData(form).forEach(function (value, key) {
      if (typeof value === "string" && value !== "") {
        out.append(key, value);
      }
    });
    return out;
  }

  function show(name, el, nodes) {
    el.replaceChildren.apply(el, nodes);
    el.setAttribute("data-live-shown", name);
  }

  function apply(doc, query) {
    targets.forEach(function (el) {
      var name = el.getAttribute("data-live");
      var fresh = doc.querySelector('[data-live="' + name + '"]');
      if (fresh) {
        show(name, el, Array.prototype.slice.call(document.importNode(fresh, true).childNodes));
      }
    });
    if (title) {
      title.textContent = query ? title.getAttribute("data-live-title") : firstTitle;
    }
  }

  function restore() {
    targets.forEach(function (el) {
      var name = el.getAttribute("data-live");
      show(name, el, firstContent[name]);
    });
    if (title) {
      title.textContent = firstTitle;
    }
  }

  function run() {
    window.clearTimeout(timer);
    var query = params();
    if (pending) {
      pending.abort();
    }
    // The landing page goes back to its own latest list when the box is emptied.
    if (!onModelsPage && !input.value.trim()) {
      pending = null;
      restore();
      return;
    }
    pending = window.AbortController ? new AbortController() : null;
    var options = { credentials: "same-origin", headers: { Accept: "text/html" } };
    if (pending) {
      options.signal = pending.signal;
    }
    fetch("/models?" + query.toString(), options)
      .then(function (response) {
        return response.ok ? response.text() : Promise.reject(new Error("search failed"));
      })
      .then(function (text) {
        apply(new DOMParser().parseFromString(text, "text/html"), input.value.trim());
        if (onModelsPage && window.history.replaceState) {
          var qs = query.toString();
          window.history.replaceState(null, "", qs ? "/models?" + qs : "/models");
        }
      })
      .catch(function () {
        // Aborted by a newer keystroke, or the network failed: the old list stays.
      });
  }

  input.addEventListener("input", function () {
    window.clearTimeout(timer);
    timer = window.setTimeout(run, PAUSE_MS);
  });
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    run();
  });
})();
