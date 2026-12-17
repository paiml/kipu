// SPDX-License-Identifier: Apache-2.0
/*
 * Kipu browser uploader. Reads files (or a dropped folder) in slices, hashes them with the
 * WebAssembly module (BLAKE3 and SHA-256 in one pass), sends the missing parts to the API
 * with progress and retries, and then commits the new files with one request. Everything it
 * writes into the page goes through textContent, never innerHTML. Same-origin only.
 */
(function () {
  "use strict";

  var root = document.getElementById("uploader");
  if (!root) {
    return;
  }

  var API = root.getAttribute("data-api");
  var CSRF = root.getAttribute("data-csrf");
  var WASM = root.getAttribute("data-wasm");
  var FILES_URL = root.getAttribute("data-files");
  var DEFAULT_BRANCH = root.getAttribute("data-default-branch");
  var SLICE = 4 * 1024 * 1024;
  var PARALLEL_PARTS = 3;
  var RETRIES = 3;

  var list = document.getElementById("upload-list");
  var statusLine = document.getElementById("upload-status");
  var form = document.getElementById("commit-form");
  var commitButton = document.getElementById("commit-button");
  var dropzone = document.getElementById("dropzone");
  var fileInput = document.getElementById("file-input");
  var dirInput = document.getElementById("dir-input");

  var entries = [];
  var running = false;
  var wasm = null;

  // ---------- small helpers ----------

  function hex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i += 1) {
      out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    }
    return out;
  }

  function humanSize(bytes) {
    var units = ["B", "KB", "MB", "GB", "TB"];
    var value = bytes;
    var unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit += 1;
    }
    return (unit === 0 ? String(value) : value.toFixed(1)) + " " + units[unit];
  }

  function say(text, isError) {
    statusLine.textContent = text;
    statusLine.className = isError ? "upload-status upload-error" : "upload-status";
  }

  function sleep(ms) {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, ms);
    });
  }

  function problemText(status, body) {
    try {
      var parsed = JSON.parse(body);
      if (parsed && parsed.detail) {
        return parsed.detail;
      }
    } catch (err) {
      // Not JSON: fall through to the status.
    }
    return "The server answered " + status + ".";
  }

  function headers(extra) {
    var base = { "X-CSRF-Token": CSRF, "Kipu-Protocol": "1" };
    for (var key in extra) {
      if (Object.prototype.hasOwnProperty.call(extra, key)) {
        base[key] = extra[key];
      }
    }
    return base;
  }

  function api(method, url, body) {
    var options = { method: method, headers: headers(body ? { "Content-Type": "application/json" } : {}) };
    if (body) {
      options.body = JSON.stringify(body);
    }
    return fetch(url, options).then(function (response) {
      return response.text().then(function (text) {
        if (!response.ok) {
          var error = new Error(problemText(response.status, text));
          error.status = response.status;
          throw error;
        }
        return text ? JSON.parse(text) : null;
      });
    });
  }

  // ---------- hashing ----------

  function loadWasm() {
    if (wasm) {
      return Promise.resolve(wasm);
    }
    return fetch(WASM)
      .then(function (response) {
        return response.arrayBuffer();
      })
      .then(function (bytes) {
        return WebAssembly.instantiate(bytes, {});
      })
      .then(function (result) {
        wasm = result.instance.exports;
        return wasm;
      });
  }

  function hashFile(file, onProgress) {
    return loadWasm().then(function (x) {
      x.kipu_hash_reset();
      var input = x.kipu_alloc(SLICE);
      var output = x.kipu_alloc(64);
      function step(offset) {
        if (offset >= file.size) {
          x.kipu_hash_finish(output);
          var digest = new Uint8Array(x.memory.buffer, output, 64).slice();
          x.kipu_free(input, SLICE);
          x.kipu_free(output, 64);
          return { blake3: hex(digest.slice(0, 32)), sha256: hex(digest.slice(32)) };
        }
        var end = Math.min(offset + SLICE, file.size);
        return file
          .slice(offset, end)
          .arrayBuffer()
          .then(function (buffer) {
            new Uint8Array(x.memory.buffer, input, buffer.byteLength).set(new Uint8Array(buffer));
            x.kipu_hash_update(input, buffer.byteLength);
            onProgress(end / file.size);
            return step(end);
          });
      }
      return Promise.resolve(step(0));
    });
  }

  // ---------- upload ----------

  function putPart(url, blob, onBytes) {
    return new Promise(function (resolve, reject) {
      var request = new XMLHttpRequest();
      request.open("PUT", url);
      request.setRequestHeader("X-CSRF-Token", CSRF);
      request.setRequestHeader("Kipu-Protocol", "1");
      request.upload.onprogress = function (event) {
        onBytes(event.loaded);
      };
      request.onload = function () {
        if (request.status === 204) {
          resolve();
          return;
        }
        var error = new Error(problemText(request.status, request.responseText));
        error.status = request.status;
        reject(error);
      };
      request.onerror = function () {
        reject(new Error("The connection failed."));
      };
      request.send(blob);
    });
  }

  function retrying(task) {
    function attempt(count) {
      return task().catch(function (error) {
        var transient = !error.status || error.status >= 500;
        if (!transient || count >= RETRIES) {
          throw error;
        }
        return sleep(300 * (count + 1)).then(function () {
          return attempt(count + 1);
        });
      });
    }
    return attempt(0);
  }

  function partLength(entry, missing, number) {
    return Math.min(missing.part_size, entry.file.size - (number - 1) * missing.part_size);
  }

  // Which parts the server already has (they count as sent) and which are still to send.
  function planParts(entry, missing) {
    var have = {};
    missing.received.forEach(function (n) {
      have[n] = true;
    });
    var plan = { done: 0, pending: [] };
    for (var n = 1; n <= missing.parts; n += 1) {
      if (have[n]) {
        plan.done += partLength(entry, missing, n);
      } else {
        plan.pending.push(n);
      }
    }
    return plan;
  }

  function sentBytes(progress) {
    var sent = progress.done;
    Object.keys(progress.inFlight).forEach(function (key) {
      sent += progress.inFlight[key];
    });
    return sent;
  }

  function sendPart(entry, missing, number, progress, report) {
    var start = (number - 1) * missing.part_size;
    var blob = entry.file.slice(start, start + partLength(entry, missing, number));
    var url = missing.part_url.replace("{n}", String(number));
    return retrying(function () {
      return putPart(url, blob, function (loaded) {
        progress.inFlight[number] = loaded;
        report();
      });
    }).then(function () {
      delete progress.inFlight[number];
      progress.done += blob.size;
      report();
    });
  }

  function uploadParts(entry, missing) {
    var plan = planParts(entry, missing);
    var progress = { done: plan.done, inFlight: {} };
    function report() {
      setProgress(entry, sentBytes(progress) / Math.max(entry.file.size, 1), "Uploading");
    }
    function worker() {
      if (plan.pending.length === 0) {
        return Promise.resolve();
      }
      return sendPart(entry, missing, plan.pending.shift(), progress, report).then(worker);
    }
    var workers = [];
    for (var i = 0; i < PARALLEL_PARTS; i += 1) {
      workers.push(worker());
    }
    return Promise.all(workers);
  }

  function processEntry(entry) {
    setProgress(entry, 0, "Hashing");
    return hashFile(entry.file, function (fraction) {
      setProgress(entry, fraction, "Hashing");
    })
      .then(function (digests) {
        entry.blake3 = digests.blake3;
        return api("POST", API + "/preupload", {
          files: [{ path: entry.path, size: entry.file.size, blake3: digests.blake3, sha256: digests.sha256 }],
        }).then(function (plan) {
          if (!plan.missing.length) {
            return null;
          }
          return uploadParts(entry, plan.missing[0]).then(function () {
            return api("POST", plan.missing[0].complete_url, { blake3: digests.blake3, sha256: digests.sha256 });
          });
        });
      })
      .then(function () {
        setProgress(entry, 1, "Ready");
        entry.state = "done";
      })
      .catch(function (error) {
        entry.state = "failed";
        setProgress(entry, 0, "Failed: " + error.message);
      });
  }

  function runQueue() {
    if (running) {
      return;
    }
    running = true;
    function next() {
      var entry = entries.find(function (e) {
        return e.state === "queued";
      });
      if (!entry) {
        running = false;
        refreshCommit();
        return Promise.resolve();
      }
      entry.state = "working";
      refreshCommit();
      return processEntry(entry).then(next);
    }
    next();
  }

  // ---------- list and commit button ----------

  function setProgress(entry, fraction, text) {
    entry.bar.value = Math.round(fraction * 100);
    entry.status.textContent = text;
  }

  function addRow(entry) {
    var row = document.createElement("li");
    row.className = "upload-row";
    var name = document.createElement("span");
    name.className = "upload-name";
    name.textContent = entry.path;
    var size = document.createElement("span");
    size.className = "upload-size mono";
    size.textContent = humanSize(entry.file.size);
    var bar = document.createElement("progress");
    bar.max = 100;
    bar.value = 0;
    bar.setAttribute("aria-label", "Progress of " + entry.path);
    var status = document.createElement("span");
    status.className = "upload-state";
    status.textContent = "Waiting";
    var remove = document.createElement("button");
    remove.type = "button";
    remove.className = "btn btn-default";
    remove.textContent = "Remove";
    remove.setAttribute("aria-label", "Remove " + entry.path);
    remove.addEventListener("click", function () {
      if (entry.state === "working") {
        return;
      }
      entries.splice(entries.indexOf(entry), 1);
      row.remove();
      refreshCommit();
    });
    row.appendChild(name);
    row.appendChild(size);
    row.appendChild(bar);
    row.appendChild(status);
    row.appendChild(remove);
    list.appendChild(row);
    entry.bar = bar;
    entry.status = status;
    entry.row = row;
  }

  function refreshCommit() {
    var ready = entries.length > 0 && entries.every(function (e) {
      return e.state === "done";
    });
    commitButton.disabled = !ready;
    if (ready) {
      say(entries.length + (entries.length === 1 ? " file is" : " files are") + " uploaded. Write a message and commit.", false);
    }
  }

  function normalizePath(path) {
    return path.replace(/^\.?\/+/, "").normalize("NFC");
  }

  function addFile(file, path) {
    var clean = normalizePath(path);
    if (!clean) {
      return;
    }
    var existing = entries.find(function (e) {
      return e.path === clean;
    });
    if (existing) {
      if (existing.state === "working") {
        return;
      }
      entries.splice(entries.indexOf(existing), 1);
      existing.row.remove();
    }
    var entry = { path: clean, file: file, state: "queued", blake3: null };
    entries.push(entry);
    addRow(entry);
  }

  function addPicked(files) {
    for (var i = 0; i < files.length; i += 1) {
      addFile(files[i], files[i].webkitRelativePath || files[i].name);
    }
    commitButton.disabled = true;
    runQueue();
  }

  // ---------- drag and drop, including folders ----------

  function readAll(reader) {
    return new Promise(function (resolve, reject) {
      var all = [];
      function more() {
        reader.readEntries(function (batch) {
          if (!batch.length) {
            resolve(all);
            return;
          }
          all = all.concat(Array.prototype.slice.call(batch));
          more();
        }, reject);
      }
      more();
    });
  }

  function walk(entry, out) {
    if (entry.isFile) {
      return new Promise(function (resolve, reject) {
        entry.file(function (file) {
          out.push({ file: file, path: entry.fullPath });
          resolve();
        }, reject);
      });
    }
    return readAll(entry.createReader()).then(function (children) {
      return children.reduce(function (chain, child) {
        return chain.then(function () {
          return walk(child, out);
        });
      }, Promise.resolve());
    });
  }

  function onDrop(event) {
    event.preventDefault();
    dropzone.classList.remove("dropzone-active");
    var items = event.dataTransfer && event.dataTransfer.items;
    if (!items || !items.length || !items[0].webkitGetAsEntry) {
      addPicked(event.dataTransfer.files);
      return;
    }
    var roots = [];
    for (var i = 0; i < items.length; i += 1) {
      var entry = items[i].webkitGetAsEntry();
      if (entry) {
        roots.push(entry);
      }
    }
    var found = [];
    roots
      .reduce(function (chain, entry) {
        return chain.then(function () {
          return walk(entry, found);
        });
      }, Promise.resolve())
      .then(function () {
        found.forEach(function (item) {
          addFile(item.file, item.path);
        });
        commitButton.disabled = true;
        runQueue();
      })
      .catch(function () {
        say("A dropped folder could not be read.", true);
      });
  }

  // ---------- commit ----------

  function currentHead(branch) {
    return api("GET", API + "/refs").then(function (response) {
      var found = response.refs.find(function (r) {
        return r.name === "refs/heads/" + branch;
      });
      return found ? found.revision : null;
    });
  }

  function onSubmit(event) {
    event.preventDefault();
    var message = document.getElementById("commit-message").value.trim();
    var branch = document.getElementById("commit-branch").value.trim() || DEFAULT_BRANCH;
    if (!message) {
      say("Write a commit message first.", true);
      return;
    }
    commitButton.disabled = true;
    say("Committing...", false);
    currentHead(branch)
      .then(function (head) {
        return api("POST", API + "/commit", {
          ref: "refs/heads/" + branch,
          expected_head: head,
          message: message,
          changes: entries.map(function (e) {
            return { op: "put", path: e.path, blake3: e.blake3 };
          }),
        });
      })
      .then(function () {
        window.removeEventListener("beforeunload", warn);
        var target = branch === DEFAULT_BRANCH ? FILES_URL : FILES_URL + "?revision=" + encodeURIComponent(branch);
        window.location.assign(target);
      })
      .catch(function (error) {
        commitButton.disabled = false;
        if (error.status === 409) {
          say("Someone pushed to " + branch + " while you were uploading. Reload and commit again; the uploaded files are kept.", true);
        } else {
          say(error.message, true);
        }
      });
  }

  function warn(event) {
    if (entries.length > 0) {
      event.preventDefault();
      event.returnValue = "";
    }
  }

  // ---------- wiring ----------

  function wire() {
    if (!window.WebAssembly || !window.File || !window.fetch) {
      say("This browser cannot run the uploader. Use kipu push instead.", true);
      dropzone.hidden = true;
      return;
    }
    dropzone.addEventListener("dragover", function (event) {
      event.preventDefault();
      dropzone.classList.add("dropzone-active");
    });
    dropzone.addEventListener("dragleave", function () {
      dropzone.classList.remove("dropzone-active");
    });
    dropzone.addEventListener("drop", onDrop);
    dropzone.addEventListener("keydown", function (event) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        fileInput.click();
      }
    });
    document.getElementById("pick-files").addEventListener("click", function () {
      fileInput.click();
    });
    document.getElementById("pick-folder").addEventListener("click", function () {
      dirInput.click();
    });
    fileInput.addEventListener("change", function () {
      addPicked(fileInput.files);
      fileInput.value = "";
    });
    dirInput.addEventListener("change", function () {
      addPicked(dirInput.files);
      dirInput.value = "";
    });
    form.addEventListener("submit", onSubmit);
    window.addEventListener("beforeunload", warn);
    root.setAttribute("data-ready", "true");
  }

  wire();
})();
