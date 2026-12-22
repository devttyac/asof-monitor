(function () {
  "use strict";

  function initDrawer() {
    var rail = document.getElementById("command-rail");
    var toggle = document.querySelector("[data-nav-toggle]");
    var backdrop = document.querySelector(".rail-backdrop");
    var closers = document.querySelectorAll("[data-nav-close]");
    var anchorLinks = document.querySelectorAll("[data-nav-anchor]");

    if (!rail || !toggle) {
      return;
    }

    function setOpen(open) {
      rail.classList.toggle("is-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      if (backdrop) {
        backdrop.hidden = !open;
      }
      if (open) {
        var firstLink = rail.querySelector("a, button");
        if (firstLink && typeof firstLink.focus === "function") {
          firstLink.focus();
        }
      }
    }

    toggle.addEventListener("click", function () {
      var isOpen = rail.classList.contains("is-open");
      setOpen(!isOpen);
    });

    for (var i = 0; i < closers.length; i += 1) {
      closers[i].addEventListener("click", function () {
        setOpen(false);
        toggle.focus();
      });
    }

    for (var j = 0; j < anchorLinks.length; j += 1) {
      anchorLinks[j].addEventListener("click", function () {
        if (rail.classList.contains("is-open")) {
          setOpen(false);
        }
      });
    }

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && rail.classList.contains("is-open")) {
        setOpen(false);
        toggle.focus();
      }
    });
  }

  function initRetryBanner() {
    var retryBtn = document.querySelector("[data-retry-btn]");
    if (!retryBtn) {
      return;
    }
    retryBtn.addEventListener("click", function () {
      window.location.reload();
    });
  }

  function init() {
    initDrawer();
    initRetryBanner();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
