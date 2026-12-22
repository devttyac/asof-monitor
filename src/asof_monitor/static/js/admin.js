(function () {
  "use strict";

  function fallbackCopyText(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "readonly");
    area.className = "field-sr";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_err) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text).then(
        function () {
          return true;
        },
        function () {
          return fallbackCopyText(text);
        }
      );
    }
    return Promise.resolve(fallbackCopyText(text));
  }

  function readRecoveryCodes() {
    var nodes = document.querySelectorAll("[data-recovery-code]");
    var codes = [];
    for (var i = 0; i < nodes.length; i += 1) {
      var val = (nodes[i].textContent || "").trim();
      if (val) {
        codes.push(val);
      }
    }
    return codes;
  }

  function setStatus(statusEl, message) {
    if (statusEl) {
      statusEl.textContent = message;
    }
  }

  function initRecoveryCodes() {
    var copyBtn = document.querySelector("[data-copy-codes]");
    var downloadBtn = document.querySelector("[data-download-codes]");
    var statusEl = document.querySelector("[data-codes-status]");

    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        var codes = readRecoveryCodes();
        if (!codes.length) {
          setStatus(statusEl, "No codes available.");
          return;
        }
        copyText(codes.join("\n")).then(function (ok) {
          setStatus(statusEl, ok ? "Copied all codes to clipboard." : "Copy failed. Select codes manually.");
        });
      });
    }

    if (downloadBtn) {
      downloadBtn.addEventListener("click", function () {
        var codes = readRecoveryCodes();
        if (!codes.length) {
          setStatus(statusEl, "No codes available.");
          return;
        }
        var content = [
          "ASOF Monitor Recovery Codes",
          "Single-use backup codes. Store offline in a password manager.",
          "",
          codes.join("\n"),
          ""
        ].join("\n");
        var blob = new Blob([content], { type: "text/plain;charset=utf-8" });
        var url = URL.createObjectURL(blob);
        var link = document.createElement("a");
        link.href = url;
        link.download = "asof-monitor-recovery-codes.txt";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
        setStatus(statusEl, "Downloaded asof-monitor-recovery-codes.txt.");
      });
    }
  }

  function initMfaConfirmGate() {
    var checkbox = document.querySelector("[data-saved-confirmation]");
    var confirmBtn = document.querySelector("[data-mfa-confirm-btn]");
    if (!checkbox || !confirmBtn) {
      return;
    }

    function sync() {
      confirmBtn.disabled = !checkbox.checked;
    }

    sync();
    checkbox.addEventListener("change", sync);
  }

  function initCopyButtons() {
    var buttons = document.querySelectorAll("[data-copy-text]");
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].addEventListener("click", function (event) {
        var btn = event.currentTarget;
        var sourceId = btn.getAttribute("data-copy-source");
        var directValue = btn.getAttribute("data-copy-value");
        var text = "";

        if (sourceId) {
          var target = document.getElementById(sourceId);
          text = target ? (target.textContent || "").trim() : "";
        } else if (directValue) {
          text = directValue;
        }

        if (!text) {
          return;
        }

        var originalLabel = btn.getAttribute("data-original-label") || btn.textContent || "Copy";
        btn.setAttribute("data-original-label", originalLabel);

        copyText(text).then(function (ok) {
          btn.textContent = ok ? "Copied" : "Copy failed";
          window.setTimeout(function () {
            btn.textContent = originalLabel;
          }, 1800);
        });
      });
    }
  }

  function init() {
    initRecoveryCodes();
    initMfaConfirmGate();
    initCopyButtons();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
