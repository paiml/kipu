// SPDX-License-Identifier: Apache-2.0
/*
 * Live preview for the card editor. While the person types, 400 ms after the last change, the
 * draft goes to the preview route and the answer fills in the rendered card, the warnings and
 * the problems at their fields. Without this script the form still works: Preview and Save are
 * ordinary buttons and the server renders the same page. The only markup this script inserts is
 * the rendered card the server sends; everything else is written with textContent. The script
 * also asks before the page is left with changes that are not saved. Same origin only.
 */
(function () {
  "use strict";

  var PAUSE_MS = 400;
  var PREVIEW_FAILED = "The preview could not be updated. The last preview is still shown.";
  var TEXT_FIELDS = ["license", "license_name", "license_link", "library_name", "pipeline_tag"];
  var LIST_FIELDS = ["language", "tags", "base_model", "datasets", "metrics"];

  var root = document.getElementById("card-editor");
  var form = document.getElementById("card-form");
  var previewButton = document.getElementById("card-preview-button");
  var preview = document.getElementById("card-preview");
  var warningList = document.getElementById("card-warnings");
  if (!root || !form || !preview || !warningList || !window.fetch) {
    return;
  }

  var API = root.getAttribute("data-api");
  var CSRF = root.getAttribute("data-csrf");
  var timer = 0;
  var sequence = 0;
  var controller = null;
  var dirty = false;
  var shownWarnings = [];

  // ---------- reading the form ----------

  function valueOf(name) {
    var el = form.elements.namedItem(name);
    return el && typeof el.value === "string" ? el.value : "";
  }

  function lines(value) {
    var out = [];
    value.split("\n").forEach(function (line) {
      var trimmed = line.trim();
      if (trimmed) {
        out.push(trimmed);
      }
    });
    return out;
  }

  function readDraft() {
    var fields = {};
    TEXT_FIELDS.forEach(function (name) {
      fields[name] = valueOf(name);
    });
    LIST_FIELDS.forEach(function (name) {
      fields[name] = lines(valueOf(name));
    });
    return {
      mode: valueOf("mode") === "source" ? "source" : "form",
      expected_head: valueOf("expected_head") || null,
      fields: fields,
      body: valueOf("body"),
      text: valueOf("text")
    };
  }

  // ---------- showing the answer ----------

  function renderWarnings(items) {
    warningList.textContent = "";
    items.forEach(function (text) {
      var item = document.createElement("li");
      item.textContent = text;
      warningList.appendChild(item);
    });
  }

  function clearProblems() {
    var errorLines = form.querySelectorAll(".field-error");
    Array.prototype.forEach.call(errorLines, function (line) {
      var id = line.id.replace(/-error$/, "");
      var input = form.elements.namedItem(id);
      line.textContent = "";
      line.hidden = true;
      if (input) {
        input.removeAttribute("aria-invalid");
        input.setAttribute("aria-describedby", id + "-hint");
      }
    });
  }

  // Marks each problem at its field. Problems at a name with no field on the page are returned
  // as plain messages, so they still reach the person in the warnings list.
  function markProblems(problems) {
    var unplaced = [];
    problems.forEach(function (problem) {
      var input = form.elements.namedItem(problem.field);
      var line = document.getElementById(problem.field + "-error");
      if (input && line) {
        line.textContent = problem.message;
        line.hidden = false;
        input.setAttribute("aria-invalid", "true");
        input.setAttribute("aria-describedby", problem.field + "-hint " + problem.field + "-error");
      } else {
        unplaced.push(problem.message);
      }
    });
    return unplaced;
  }

  function apply(answer) {
    clearProblems();
    var unplaced = markProblems(answer.errors || []);
    shownWarnings = (answer.warnings || []).concat(unplaced);
    renderWarnings(shownWarnings);
    preview.innerHTML = answer.html || "";
  }

  function failed() {
    renderWarnings(shownWarnings.concat([PREVIEW_FAILED]));
  }

  // ---------- asking for a preview ----------

  function requestPreview() {
    window.clearTimeout(timer);
    timer = 0;
    sequence += 1;
    var mine = sequence;
    if (controller) {
      controller.abort();
    }
    controller = window.AbortController ? new AbortController() : null;
    var options = {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-CSRF-Token": CSRF
      },
      body: JSON.stringify(readDraft())
    };
    if (controller) {
      options.signal = controller.signal;
    }
    fetch(API, options)
      .then(function (response) {
        if (!response.ok) {
          throw new Error("The server answered " + response.status + ".");
        }
        return response.json();
      })
      .then(function (answer) {
        if (mine === sequence) {
          apply(answer);
        }
      })
      .catch(function () {
        // A newer request has replaced this one, or the answer could not be used.
        if (mine === sequence) {
          failed();
        }
      });
  }

  function schedule() {
    window.clearTimeout(timer);
    timer = window.setTimeout(requestPreview, PAUSE_MS);
  }

  // ---------- events ----------

  form.addEventListener("input", function (event) {
    if (!event.target || event.target.name === "message") {
      return;
    }
    dirty = true;
    schedule();
  });

  // Enter in a field submits with the first button, which is Preview. With the script running
  // that press is a preview request; Save is the only submit that leaves the page.
  form.addEventListener("submit", function (event) {
    var submitter = event.submitter;
    if (!submitter) {
      return;
    }
    if (submitter.value === "save") {
      window.clearTimeout(timer);
      dirty = false;
      return;
    }
    event.preventDefault();
    requestPreview();
  });

  window.addEventListener("beforeunload", function (event) {
    if (dirty) {
      event.preventDefault();
      event.returnValue = "";
    }
  });

  // The script previews while typing, so the button is no longer needed.
  if (previewButton) {
    previewButton.hidden = true;
  }

  // Show the saved card at once, unless the server already sent a preview or problems to fix.
  var problemShown = form.querySelector(".field-error:not([hidden])");
  if (document.getElementById("card-preview-empty") && !problemShown) {
    requestPreview();
  }
})();
