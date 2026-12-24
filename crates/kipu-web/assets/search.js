// SPDX-License-Identifier: Apache-2.0
/*
 * Live search for the landing page and the Models view. Without this script the search form is
 * an ordinary GET form: Enter opens /models?q=... . With it, typing (after a short pause) or
 * Enter asks the server for the same page and swaps in the parts marked data-live, so the list
 * (and, on the Models view, the sidebar counts) follow the text without a reload. Changing the
 * sort searches at once, and the pager links load their page in place and add a history entry;
 * Back after one of those reloads the page the browser returns to.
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
  var paged = false;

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

  function cancel() {
    if (pending) {
      pending.abort();
    }
    pending = null;
  }

  // Fetches the page at url and swaps in its live parts; done runs once they are shown.
  function fetchInto(url, done) {
    cancel();
    pending = window.AbortController ? new AbortController() : null;
    var options = { credentials: "same-origin", headers: { Accept: "text/html" } };
    if (pending) {
      options.signal = pending.signal;
    }
    fetch(url, options)
      .then(function (response) {
        return response.ok ? response.text() : Promise.reject(new Error("search failed"));
      })
      .then(function (text) {
        apply(new DOMParser().parseFromString(text, "text/html"), input.value.trim());
        done();
      })
      .catch(function () {
        // Aborted by a newer keystroke, or the network failed: the old list stays.
      });
  }

  function run() {
    window.clearTimeout(timer);
    var query = params();
    cancel();
    // The landing page goes back to its own latest list when the box is emptied.
    if (!onModelsPage && !input.value.trim()) {
      restore();
      return;
    }
    fetchInto("/models?" + query.toString(), function () {
      if (onModelsPage && window.history.replaceState) {
        var qs = query.toString();
        window.history.replaceState(null, "", qs ? "/models?" + qs : "/models");
      }
    });
  }

  // A click on a pager link loads that page in place, unless a modifier key asks for a new tab.
  function turnPage(event) {
    var link = event.target.closest ? event.target.closest(".pager a") : null;
    if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    if (link.origin !== window.location.origin || link.pathname !== "/models") {
      return;
    }
    event.preventDefault();
    window.clearTimeout(timer);
    fetchInto(link.href, function () {
      paged = true;
      window.history.pushState(null, "", link.href);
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
  var sort = form.querySelector("select[name=sort]");
  if (sort) {
    sort.addEventListener("change", run);
  }
  var results = document.querySelector("[data-live=results]");
  if (results) {
    results.addEventListener("click", turnPage);
  }
  // The page swapped in place is not the one the browser goes back to: reload to show it.
  window.addEventListener("popstate", function () {
    if (paged) {
      window.location.reload();
    }
  });
})();
