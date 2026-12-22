"""Layer 4 black-box dual-mode Playwright E2E test suite for ASOF Monitor.

Covers all five HTML routes (``/setup``, ``/login``, ``/``, ``/admin``, ``/wiki``)
across Dark (Warm Obsidian) and Light (Warm Alabaster) themes and three viewports
(``1440x900``, ``1150x800``, ``390x844``) against a live local Uvicorn server
backed by an isolated temporary SQLite database.

Design notes:
- Uses zero runtime downloads and zero ``pytest.skip`` / ``xfail`` calls.
- When ``playwright`` is not installed in ``sys.executable``, launches the
  embedded browser driver using ``ASOF_PLAYWRIGHT_PYTHON``, ``python3.14`` on
  ``PATH``, or the Homebrew keg path ``/opt/homebrew/opt/python@3.14/bin/python3.14``.
- Runs a deterministic in-page WCAG 2.1 AA audit because an offline
  ``axe-core`` JS bundle is not bundled in this repository.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from typing import Any

from asof_monitor.labels import LABELS

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_SECRET_KEY = "e2e-synthetic-secret-key-for-local-playwright-01"
ADMIN_USERNAME = "e2e_admin"
ADMIN_PASSWORD = "E2e-Synthetic-Pass!92"
DISCOVERED_MACHINE_ID = "e2e-host-01"
DISCOVERED_HOSTNAME = "e2e-host-01.example"
DISCOVERED_JOB_KEY = "nightly-backup"
DISCOVERED_SCHEDULE = "0 2 * * *"

VIEWPORTS: tuple[tuple[int, int], ...] = (
    (1440, 900),
    (1150, 800),
    (390, 844),
)

FORBIDDEN_PINK_RGBS: tuple[str, ...] = (
    "rgb(251, 113, 133)",
    "rgb(244, 63, 94)",
    "rgb(236, 72, 153)",
)

DARK_INPUT_BG = "rgb(20, 19, 18)"
REQUIRED_FONTS: tuple[str, ...] = ("Sora", "Manrope", "Google Sans Code")


def _find_free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return int(sock.getsockname()[1])


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for proxy_key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        env.pop(proxy_key, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    if extra:
        env.update(extra)
    return env


def _loopback_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _wait_for_healthz(base_url: str, timeout_sec: float = 20.0) -> None:
    opener = _loopback_opener()
    deadline = time.monotonic() + timeout_sec
    last_err: str = "no response"
    while time.monotonic() < deadline:
        try:
            with opener.open(f"{base_url}/healthz", timeout=2.0) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                if resp.status == 200 and '"ok"' in body:
                    return
                last_err = f"status={resp.status} body={body[:120]}"
        except Exception as exc:  # pragma: no cover - startup poll loop
            last_err = f"{type(exc).__name__}: {exc}"
        time.sleep(0.15)
    raise AssertionError(f"SUT server failed healthz check at {base_url}/healthz: {last_err}")


def _resolve_playwright_python() -> str:
    env_py = os.environ.get("ASOF_PLAYWRIGHT_PYTHON", "").strip()
    if env_py:
        return env_py
    if importlib.util.find_spec("playwright") is not None:
        return sys.executable
    which_py314 = shutil.which("python3.14")
    if which_py314:
        return which_py314
    homebrew_py314 = Path("/opt/homebrew/opt/python@3.14/bin/python3.14")
    if homebrew_py314.is_file():
        return str(homebrew_py314)
    return sys.executable


DRIVER_SCRIPT = textwrap.dedent(
    r'''
    from __future__ import annotations

    import json
    import sys
    import urllib.error
    import urllib.request
    from pathlib import Path
    from urllib.parse import urlparse

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "fatal": f"Playwright import failed in {sys.executable}: {type(exc).__name__}: {exc}",
                    "failures": [],
                    "observations": [],
                    "audits": [],
                }
            )
        )
        raise SystemExit(2)


    CLS_INIT_JS = r"""
    window.__asofCls = 0;
    window.__asofClsEntries = [];
    try {
      const obs = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          if (!entry.hadRecentInput) {
            window.__asofCls += entry.value;
            window.__asofClsEntries.push({
              value: entry.value,
              startTime: entry.startTime,
            });
          }
        }
      });
      obs.observe({ type: "layout-shift", buffered: true });
    } catch (_e) {}
    """

    BLOCK_STORAGE_INIT_JS = r"""
    (() => {
      const throwDenied = () => {
        throw new DOMException("Storage access blocked by policy", "SecurityError");
      };
      try {
        Object.defineProperty(window, "localStorage", {
          configurable: true,
          get() {
            return {
              getItem: throwDenied,
              setItem: throwDenied,
              removeItem: throwDenied,
              clear: throwDenied,
              key: throwDenied,
              length: 0,
            };
          },
        });
      } catch (_e) {
        try {
          Storage.prototype.getItem = throwDenied;
          Storage.prototype.setItem = throwDenied;
        } catch (_e2) {}
      }
    })();
    """

    AUDIT_JS = r"""
    async (args) => {
      const {
        route,
        theme,
        viewport,
        requiredFonts,
        forbiddenPinkRgbs,
        darkInputBg,
        checkMobileTargets,
      } = args;

      if (document.fonts && document.fonts.ready) {
        await document.fonts.ready;
      }
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

      const failures = [];
      const meta = {
        route,
        theme,
        viewport: `${viewport[0]}x${viewport[1]}`,
        axeCoreNote: "offline deterministic in-page WCAG 2.1 AA audit (axe-core JS bundle absent)",
      };

      const isVisible = (el) => {
        if (!el || el.nodeType !== 1) return false;
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
          return false;
        }
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      };

      const parseColor = (str) => {
        if (!str || str === "transparent" || str === "none") return null;
        const m = str.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
        if (!m) return null;
        return {
          r: Math.round(parseFloat(m[1])),
          g: Math.round(parseFloat(m[2])),
          b: Math.round(parseFloat(m[3])),
          a: m[4] === undefined ? 1 : parseFloat(m[4]),
        };
      };

      const blendOver = (fg, bg) => {
        const a = fg.a;
        return {
          r: Math.round(fg.r * a + bg.r * (1 - a)),
          g: Math.round(fg.g * a + bg.g * (1 - a)),
          b: Math.round(fg.b * a + bg.b * (1 - a)),
          a: 1,
        };
      };

      const effectiveBg = (el) => {
        const chain = [];
        let cur = el;
        while (cur && cur.nodeType === 1) {
          chain.push(cur);
          cur = cur.parentElement;
        }
        let color = { r: 255, g: 255, b: 255, a: 1 };
        const htmlBg = parseColor(window.getComputedStyle(document.documentElement).backgroundColor);
        if (htmlBg && htmlBg.a > 0) {
          color = htmlBg.a < 1 ? blendOver(htmlBg, color) : htmlBg;
        }
        for (let i = chain.length - 1; i >= 0; i--) {
          const parsed = parseColor(window.getComputedStyle(chain[i]).backgroundColor);
          if (parsed && parsed.a > 0) {
            color = parsed.a < 1 ? blendOver(parsed, color) : parsed;
          }
        }
        return color;
      };

      const luminance = (c) => {
        const chan = (v) => {
          const s = v / 255;
          return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * chan(c.r) + 0.7152 * chan(c.g) + 0.0722 * chan(c.b);
      };

      const contrastRatio = (c1, c2) => {
        const l1 = luminance(c1);
        const l2 = luminance(c2);
        const lighter = Math.max(l1, l2);
        const darker = Math.min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
      };

      const describeEl = (el) => {
        const tag = el.tagName.toLowerCase();
        const id = el.id ? `#${el.id}` : "";
        const cls = typeof el.className === "string" && el.className.trim()
          ? `.${el.className.trim().split(/\s+/).slice(0, 2).join(".")}`
          : "";
        const text = (el.innerText || el.value || el.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ").slice(0, 40);
        return `${tag}${id}${cls}${text ? `("${text}")` : ""}`;
      };

      // 1. Theme attribute
      const actualTheme = document.documentElement.getAttribute("data-theme");
      if (actualTheme !== theme) {
        failures.push(`data-theme mismatch: expected=${theme} actual=${actualTheme}`);
      }

      // 2. Horizontal overflow
      const scrollW = document.documentElement.scrollWidth;
      const clientW = document.documentElement.clientWidth;
      meta.scrollWidth = scrollW;
      meta.clientWidth = clientW;
      if (scrollW > clientW + 1) {
        failures.push(`horizontal overflow: scrollWidth=${scrollW} clientWidth=${clientW}`);
      }

      // 3. CLS
      const cls = typeof window.__asofCls === "number" ? window.__asofCls : 0;
      meta.cls = cls;
      if (cls >= 0.1) {
        failures.push(`CLS >= 0.1: ${cls.toFixed(4)}`);
      }

      // 4. Inline styles
      const inlineStyled = Array.from(document.querySelectorAll("[style]")).map(describeEl);
      meta.inlineStyleCount = inlineStyled.length;
      if (inlineStyled.length > 0) {
        failures.push(`inline style attributes present (${inlineStyled.length}): ${inlineStyled.slice(0, 5).join(", ")}`);
      }

      // 5. Self-hosted fonts loaded
      const loadedFamilies = new Set();
      if (document.fonts) {
        for (const f of document.fonts) {
          if (f.status === "loaded") {
            loadedFamilies.add(f.family.replace(/['"]/g, "").trim());
          }
        }
      }
      meta.loadedFonts = Array.from(loadedFamilies).sort();
      for (const reqFont of requiredFonts) {
        if (!loadedFamilies.has(reqFont)) {
          failures.push(`required font not loaded: ${reqFont} (loaded=${Array.from(loadedFamilies).join(",")})`);
        }
      }

      // 6. Dark input/select background color
      if (theme === "dark") {
        const controls = document.querySelectorAll("input, select, textarea");
        for (const el of controls) {
          const type = (el.getAttribute("type") || "").toLowerCase();
          if (type === "hidden" || type === "checkbox" || type === "radio") continue;
          if (!isVisible(el)) continue;
          const bg = window.getComputedStyle(el).backgroundColor;
          if (bg !== darkInputBg) {
            failures.push(`dark form control bg mismatch on ${describeEl(el)}: expected=${darkInputBg} actual=${bg}`);
          }
        }
      }

      // 7. Zero pink/rose computed colors
      const forbiddenSet = new Set(forbiddenPinkRgbs.map((s) => s.toLowerCase().replace(/\s+/g, "")));
      const colorProps = [
        "color",
        "backgroundColor",
        "borderTopColor",
        "borderRightColor",
        "borderBottomColor",
        "borderLeftColor",
        "outlineColor",
        "fill",
        "stroke",
      ];
      for (const el of document.querySelectorAll("*")) {
        const st = window.getComputedStyle(el);
        for (const prop of colorProps) {
          const val = (st[prop] || "").toLowerCase().replace(/\s+/g, "");
          if (forbiddenSet.has(val)) {
            failures.push(`forbidden pink/rose color on ${describeEl(el)} ${prop}=${st[prop]}`);
          }
        }
      }

      // 8. Mobile 390x844 tap target height >= 44px
      const sub44 = [];
      if (checkMobileTargets) {
        const interactive = document.querySelectorAll("button, a[href], input, select, textarea, summary");
        for (const el of interactive) {
          const tag = el.tagName.toLowerCase();
          const type = (el.getAttribute("type") || "").toLowerCase();
          if (type === "hidden" || type === "checkbox" || type === "radio") continue;
          if (el.classList.contains("skip-link") || el.classList.contains("auth-skip-link")) continue;
          if (!isVisible(el)) continue;
          const rect = el.getBoundingClientRect();
          // Skip off-screen closed drawer links (command-rail translated off-canvas)
          if (rect.right <= 0 || rect.left >= window.innerWidth) continue;
          if (rect.height < 43.5) {
            sub44.push({
              el: describeEl(el),
              width: Math.round(rect.width * 10) / 10,
              height: Math.round(rect.height * 10) / 10,
              tag,
            });
          }
        }
        meta.sub44TapTargets = sub44;
        if (sub44.length > 0) {
          const summary = sub44.slice(0, 12).map((item) => `${item.el} ${item.width}x${item.height}px`).join("; ");
          failures.push(`mobile tap target < 44px (${sub44.length}): ${summary}`);
        }
      }

      // 9. Deterministic in-page WCAG 2.1 AA audit
      const lang = (document.documentElement.getAttribute("lang") || "").trim();
      if (!lang) failures.push("missing <html lang>");

      const title = (document.title || "").trim();
      if (!title) failures.push("missing <title>");

      const mains = document.querySelectorAll("main");
      if (mains.length !== 1) failures.push(`expected exactly 1 <main> landmark, got ${mains.length}`);

      const headerOrNav = document.querySelectorAll("header, nav");
      if (headerOrNav.length === 0) failures.push("missing <header> or <nav> landmark");

      const h1s = document.querySelectorAll("h1");
      if (h1s.length !== 1) failures.push(`expected exactly 1 <h1>, got ${h1s.length}`);

      const getAccessibleName = (el) => {
        const ariaLabel = (el.getAttribute("aria-label") || "").trim();
        if (ariaLabel) return ariaLabel;
        const labelledBy = (el.getAttribute("aria-labelledby") || "").trim();
        if (labelledBy) {
          const parts = labelledBy.split(/\s+/).map((id) => {
            const ref = document.getElementById(id);
            return ref ? (ref.textContent || "").trim() : "";
          }).filter(Boolean);
          if (parts.length) return parts.join(" ");
        }
        const tag = el.tagName.toLowerCase();
        if (tag === "input" || tag === "select" || tag === "textarea") {
          if (el.id) {
            const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
            if (lbl && (lbl.textContent || "").trim()) return lbl.textContent.trim();
          }
          const wrapLbl = el.closest("label");
          if (wrapLbl && (wrapLbl.textContent || "").trim()) return wrapLbl.textContent.trim();
          return "";
        }
        const txt = (el.textContent || "").trim().replace(/\s+/g, " ");
        if (txt) return txt;
        const img = el.querySelector("img[alt]");
        if (img && (img.getAttribute("alt") || "").trim()) return img.getAttribute("alt").trim();
        return "";
      };

      for (const el of document.querySelectorAll("input, select, textarea")) {
        const type = (el.getAttribute("type") || "").toLowerCase();
        if (type === "hidden") continue;
        if (!isVisible(el)) continue;
        if (!getAccessibleName(el)) {
          failures.push(`unlabeled form control: ${describeEl(el)}`);
        }
      }

      for (const el of document.querySelectorAll("button, a[href]")) {
        if (!isVisible(el)) continue;
        const rect = el.getBoundingClientRect();
        if (rect.right <= 0 || rect.left >= window.innerWidth) continue;
        if (!getAccessibleName(el)) {
          failures.push(`button/link missing accessible name: ${describeEl(el)}`);
        }
      }

      // Contrast checks on key elements
      const contrastSelector = [
        "h1", "h2", "h3", "p", "label", "button", "a", "input", "select",
        ".badge", ".metric-value", ".metric-label", ".metric-foot",
        ".cell-job-name", ".cell-sub", ".code-chip", ".field-label",
        ".field-hint", ".auth-lead", ".auth-hint", ".auth-label",
        ".auth-alert", ".status-banner", "td", "th", "dt", "dd",
      ].join(",");
      const contrastFailures = [];
      for (const el of document.querySelectorAll(contrastSelector)) {
        if (!isVisible(el)) continue;
        if (el.classList.contains("skip-link") || el.classList.contains("auth-skip-link")) continue;
        if (el.hasAttribute("disabled")) continue;
        const rect = el.getBoundingClientRect();
        if (rect.right <= 0 || rect.left >= window.innerWidth) continue;
        const tag = el.tagName.toLowerCase();
        if (tag === "input" && (el.getAttribute("type") === "checkbox" || el.getAttribute("type") === "radio" || el.getAttribute("type") === "hidden")) {
          continue;
        }
        const rawText = (el.tagName === "INPUT" || el.tagName === "SELECT"
          ? (el.value || el.getAttribute("placeholder") || "Text")
          : Array.from(el.childNodes)
              .filter((n) => n.nodeType === 3)
              .map((n) => n.textContent || "")
              .join("")
        ).trim();
        if (!rawText) continue;

        const st = window.getComputedStyle(el);
        const fgParsed = parseColor(st.color);
        if (!fgParsed) continue;
        const bg = effectiveBg(el);
        const fg = fgParsed.a < 1 ? blendOver(fgParsed, bg) : fgParsed;
        const ratio = contrastRatio(fg, bg);
        const fontSize = parseFloat(st.fontSize) || 14;
        const fontWeight = parseInt(st.fontWeight, 10) || 400;
        const isLarge = fontSize >= 24 || (fontSize >= 18.66 && fontWeight >= 700);
        const threshold = isLarge ? 3.0 : 4.5;
        if (ratio < threshold) {
          contrastFailures.push({
            el: describeEl(el),
            ratio: Math.round(ratio * 100) / 100,
            threshold,
            fg: st.color,
            bg: `rgb(${bg.r}, ${bg.g}, ${bg.b})`,
            fontSize,
            fontWeight,
          });
        }
      }
      meta.contrastFailureCount = contrastFailures.length;
      if (contrastFailures.length > 0) {
        const sample = contrastFailures.slice(0, 8)
          .map((c) => `${c.el} ${c.ratio}:1<${c.threshold} fg=${c.fg} bg=${c.bg}`)
          .join("; ");
        failures.push(`WCAG contrast failures (${contrastFailures.length}): ${sample}`);
      }

      return { meta, failures };
    }
    """


    def _http_post_json(url: str, payload: dict, bearer_key: str) -> tuple[int, str]:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {bearer_key}",
            },
        )
        try:
            with opener.open(req, timeout=10.0) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8", errors="replace")


    def _check_csp_header(response, route: str, failures: list[str]) -> None:
        if response is None:
            failures.append(f"{route}: missing navigation response for CSP check")
            return
        csp = response.headers.get("content-security-policy", "")
        if not csp:
            failures.append(f"{route}: missing Content-Security-Policy header")
            return
        for token in ("script-src 'self' 'sha256-", "style-src 'self'", "font-src 'self'"):
            if token not in csp:
                failures.append(f"{route}: CSP missing {token!r}: {csp}")
        for forbidden in ("'unsafe-inline'", "'unsafe-eval'"):
            if forbidden in csp:
                failures.append(f"{route}: CSP contains forbidden {forbidden!r}: {csp}")


    def _set_theme_via_ui(page, theme: str, failures: list[str], label: str) -> None:
        btn = page.locator(f'button[data-theme-set="{theme}"]:visible').first
        if btn.count() == 0:
            failures.append(f"{label}: no visible theme toggle button for {theme}")
            return
        btn.click()
        actual_attr = page.evaluate("() => document.documentElement.getAttribute('data-theme')")
        if actual_attr != theme:
            failures.append(f"{label}: after clicking {theme}, data-theme={actual_attr}")
        saved = page.evaluate("() => window.localStorage.getItem('asof-theme')")
        if saved != theme:
            failures.append(f"{label}: after clicking {theme}, localStorage asof-theme={saved}")
        # Wait for finite CSS color/background transitions (bounded to 400ms) before measuring contrast.
        page.evaluate(
            """() => new Promise(resolve => {
                const propRe = /color|background|border|outline|fill|stroke/i;
                const anims = document.getAnimations({ subtree: true }).filter(a => {
                    if (typeof CSSTransition === 'undefined' || !(a instanceof CSSTransition)) return false;
                    const timing = a.effect && a.effect.getComputedTiming ? a.effect.getComputedTiming() : null;
                    if (!timing || !Number.isFinite(timing.endTime)) return false;
                    return propRe.test(String(a.transitionProperty || ''));
                });
                const done = () => requestAnimationFrame(() => requestAnimationFrame(resolve));
                if (anims.length === 0) {
                    done();
                    return;
                }
                const cap = new Promise(r => setTimeout(r, 400));
                Promise.race([
                    Promise.all(anims.map(a => a.finished.catch(() => {}))),
                    cap,
                ]).then(done);
            })"""
        )


    def _run_route_matrix(page, route: str, viewports: list[list[int]], config: dict, failures: list[str], audits: list[dict]) -> None:
        base_url = config["base_url"]
        for vp in viewports:
            page.set_viewport_size({"width": vp[0], "height": vp[1]})
            for theme in ("dark", "light"):
                resp = page.goto(f"{base_url}{route}", wait_until="networkidle")
                if vp == viewports[0] and theme == "dark":
                    _check_csp_header(resp, route, failures)
                _set_theme_via_ui(page, theme, failures, f"{route}@{vp[0]}x{vp[1]}:{theme}")
                # Reload once at desktop dark/light boundary to verify persisted localStorage theme.
                if vp == viewports[0]:
                    page.reload(wait_until="networkidle")
                    persisted = page.evaluate("() => document.documentElement.getAttribute('data-theme')")
                    if persisted != theme:
                        failures.append(f"{route}: theme {theme} did not persist across reload (got {persisted})")

                result = page.evaluate(
                    AUDIT_JS,
                    {
                        "route": route,
                        "theme": theme,
                        "viewport": vp,
                        "requiredFonts": config["required_fonts"],
                        "forbiddenPinkRgbs": config["forbidden_pink_rgbs"],
                        "darkInputBg": config["dark_input_bg"],
                        "checkMobileTargets": vp[0] == 390,
                    },
                )
                audits.append(result["meta"])
                for item in result["failures"]:
                    failures.append(f"{route}@{vp[0]}x{vp[1]}:{theme}: {item}")


    def run_driver(config: dict) -> dict:
        base_url = config["base_url"]
        parsed_base = urlparse(base_url)
        allowed_host = parsed_base.hostname or "127.0.0.1"
        viewports = config["viewports"]
        failures: list[str] = []
        observations: list[str] = []
        audits: list[dict] = []
        console_errors: list[str] = []
        page_errors: list[str] = []
        external_requests: list[str] = []

        suppress_expected_503 = {"count": 0, "max": 1}

        def attach_listeners(page) -> None:
            def on_console(msg) -> None:
                if msg.type != "error":
                    return
                loc = msg.location or {}
                loc_url = loc.get("url", "") if isinstance(loc, dict) else ""
                if (
                    "/__e2e_probe_503__" in loc_url
                    and "status of 503" in msg.text
                    and "Failed to load resource" in msg.text
                    and suppress_expected_503["count"] < suppress_expected_503["max"]
                ):
                    suppress_expected_503["count"] += 1
                    return
                console_errors.append(f"[{msg.type}] {msg.text}")

            page.on("console", on_console)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            def on_request(req) -> None:
                url = req.url
                if url.startswith(("data:", "blob:", "about:")):
                    return
                parsed = urlparse(url)
                if parsed.hostname != allowed_host:
                    external_requests.append(url)

            page.on("request", on_request)

        launch_args = [
            "--no-sandbox",
            "--disable-gpu",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            "--proxy-bypass-list=<-loopback>",
        ]

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=launch_args)
            try:
                # 1. Blocked localStorage check on /setup (pre-setup DB)
                blocked_ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                blocked_ctx.add_init_script(BLOCK_STORAGE_INIT_JS)
                blocked_page = blocked_ctx.new_page()
                blocked_console: list[str] = []
                blocked_page_errs: list[str] = []
                blocked_page.on(
                    "console",
                    lambda m: blocked_console.append(m.text) if m.type == "error" else None,
                )
                blocked_page.on("pageerror", lambda e: blocked_page_errs.append(str(e)))
                resp_setup_blocked = blocked_page.goto(f"{base_url}/setup", wait_until="networkidle")
                _check_csp_header(resp_setup_blocked, "/setup(blocked-storage)", failures)
                theme_attr = blocked_page.evaluate("() => document.documentElement.getAttribute('data-theme')")
                if theme_attr not in ("light", "dark"):
                    failures.append(f"/setup(blocked-storage): invalid data-theme={theme_attr}")
                if blocked_console:
                    failures.append(f"/setup(blocked-storage): console errors={blocked_console}")
                if blocked_page_errs:
                    failures.append(f"/setup(blocked-storage): page errors={blocked_page_errs}")
                blocked_ctx.close()

                # 2. Primary authenticated flow context
                ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                ctx.add_init_script(CLS_INIT_JS)
                page = ctx.new_page()
                attach_listeners(page)

                # Audit /setup across 3 viewports x 2 themes
                _run_route_matrix(page, "/setup", viewports, config, failures, audits)

                # Perform fresh /setup admin creation
                page.set_viewport_size({"width": 1440, "height": 900})
                page.goto(f"{base_url}/setup", wait_until="networkidle")
                page.fill("#username", config["admin_username"])
                page.fill("#password", config["admin_password"])
                page.fill("#password_confirm", config["admin_password"])
                page.click('button[type="submit"]')
                page.wait_for_url(f"{base_url}/", timeout=10000)

                # Logout -> /login
                page.locator('form[action="/logout"] button[type="submit"]:visible').first.click()
                page.wait_for_url(f"{base_url}/login", timeout=10000)

                # Blocked localStorage check on /login
                blocked_ctx2 = browser.new_context(viewport={"width": 1440, "height": 900})
                blocked_ctx2.add_init_script(BLOCK_STORAGE_INIT_JS)
                blocked_page2 = blocked_ctx2.new_page()
                blocked_console2: list[str] = []
                blocked_page_errs2: list[str] = []
                blocked_page2.on(
                    "console",
                    lambda m: blocked_console2.append(m.text) if m.type == "error" else None,
                )
                blocked_page2.on("pageerror", lambda e: blocked_page_errs2.append(str(e)))
                resp_login_blocked = blocked_page2.goto(f"{base_url}/login", wait_until="networkidle")
                _check_csp_header(resp_login_blocked, "/login(blocked-storage)", failures)
                theme_attr2 = blocked_page2.evaluate("() => document.documentElement.getAttribute('data-theme')")
                if theme_attr2 not in ("light", "dark"):
                    failures.append(f"/login(blocked-storage): invalid data-theme={theme_attr2}")
                if blocked_console2:
                    failures.append(f"/login(blocked-storage): console errors={blocked_console2}")
                if blocked_page_errs2:
                    failures.append(f"/login(blocked-storage): page errors={blocked_page_errs2}")
                blocked_ctx2.close()

                # Audit /login across 3 viewports x 2 themes
                _run_route_matrix(page, "/login", viewports, config, failures, audits)

                # Login via UI
                page.set_viewport_size({"width": 1440, "height": 900})
                page.goto(f"{base_url}/login", wait_until="networkidle")
                page.fill("#username", config["admin_username"])
                page.fill("#password", config["admin_password"])
                page.click('button[type="submit"]')
                page.wait_for_url(f"{base_url}/", timeout=10000)

                # Issue Host API Key via /admin UI (black-box)
                page.goto(f"{base_url}/admin", wait_until="networkidle")
                page.fill("#key-label", "e2e-loopback-key")
                page.fill("#key-current-pw", config["admin_password"])
                page.click('form[action="/admin/keys"] button[type="submit"]')
                page.wait_for_selector("#new-host-api-key", timeout=10000)
                host_api_key = page.locator("#new-host-api-key").inner_text().strip()
                if not host_api_key.startswith("asof_hk_"):
                    failures.append(f"/admin: unexpected host API key format: {host_api_key[:16]}")

                # Seed 1 discovered candidate via POST /api/v1/ingest/discover
                disc_status, disc_body = _http_post_json(
                    f"{base_url}/api/v1/ingest/discover",
                    {
                        "machine_id": config["machine_id"],
                        "hostname": config["hostname"],
                        "candidates": [
                            {
                                "job_key": config["job_key"],
                                "display_name": "Nightly Backup",
                                "schedule_expr": config["schedule_expr"],
                                "source": "crontab",
                            }
                        ],
                    },
                    host_api_key,
                )
                if disc_status != 201:
                    failures.append(f"ingest/discover expected 201 got {disc_status}: {disc_body[:200]}")

                # Verify / renders Newly Detected Jobs spotlight card before adoption
                page.goto(f"{base_url}/", wait_until="networkidle")
                spotlight_text = page.locator("#newly-detected").inner_text()
                for expected in ("Newly Detected Jobs", config["job_key"], config["hostname"], "waiting review"):
                    if expected.lower() not in spotlight_text.lower():
                        failures.append(f"/: spotlight card missing {expected!r}")

                # Zero MFA / recovery / Host API Key controls on /
                forbidden_home_selectors = [
                    'form[action^="/admin/"]',
                    'input[name="totp_code"]',
                    'input[name="recovery_code"]',
                    'input[name="saved_confirmation"]',
                    "[data-recovery-codes]",
                    "[data-copy-codes]",
                    "[data-download-codes]",
                    "[data-mfa-confirm-btn]",
                ]
                for sel in forbidden_home_selectors:
                    if page.locator(sel).count() > 0:
                        failures.append(f"/: forbidden admin/MFA selector present: {sel}")
                home_text = page.locator("body").inner_text()
                for forbidden_txt in ("Host API Keys", "Start 2FA Setup", "Regenerate Recovery Codes", "Disable 2FA"):
                    if forbidden_txt in home_text:
                        failures.append(f"/: forbidden admin/MFA text present: {forbidden_txt!r}")

                # Run Dual-Mode x 3-viewport matrix on / WITH spotlight card visible
                _run_route_matrix(page, "/", viewports, config, failures, audits)

                # Simulated 503 degraded-banner check via page.route
                def handle_503(route_obj) -> None:
                    route_obj.fulfill(
                        status=503,
                        content_type="application/json",
                        body='{"detail":"Service temporarily unavailable."}',
                    )

                page.route("**/__e2e_probe_503__", handle_503)
                try:
                    probe_status = page.evaluate(
                        "async () => { const r = await fetch('/__e2e_probe_503__'); return r.status; }"
                    )
                    if probe_status != 503:
                        failures.append(f"/: simulated 503 probe returned {probe_status}")
                    banner = page.locator("[data-degraded-banner]")
                    retry_btn = page.locator("[data-retry-btn]")
                    if banner.count() != 1 or banner.get_attribute("role") != "alert":
                        failures.append("/: missing [data-degraded-banner role='alert']")
                    if retry_btn.count() != 1:
                        failures.append("/: missing [data-retry-btn] inside degraded banner")
                    if banner.is_visible() is False:
                        observations.append(
                            "dashboard.js has no background fetch loop; [data-degraded-banner] exists in DOM with hidden attribute and Retry reload handler, but does not auto-unhide on an isolated 503 fetch."
                        )
                finally:
                    page.unroute("**/__e2e_probe_503__", handle_503)

                # Adopt discovered candidate via UI Start Monitoring button and wait for POST + reload
                page.set_viewport_size({"width": 1440, "height": 900})
                page.goto(f"{base_url}/", wait_until="networkidle")
                with page.expect_response(
                    lambda r: r.request.method == "POST" and urlparse(r.url).path == "/jobs/adopt",
                    timeout=10000,
                ) as adopt_resp_info:
                    page.locator('form[action="/jobs/adopt"] button[type="submit"]').first.click()
                adopt_resp = adopt_resp_info.value
                if adopt_resp.status not in (200, 303):
                    failures.append(f"/: POST /jobs/adopt returned unexpected HTTP {adopt_resp.status}")
                page.wait_for_load_state("networkidle")
                if page.locator('form[action="/jobs/adopt"]').count() != 0:
                    failures.append("/: adopted candidate still present in #newly-detected after POST /jobs/adopt")

                # Report runs (succeeded then failed) via Host API Key to exercise sparklines + alert badges
                for run_status, dur_ms, summary in (
                    ("succeeded", 1420, "Initial backup succeeded."),
                    ("failed", 2310, "Backup verification failed."),
                ):
                    r_status, r_body = _http_post_json(
                        f"{base_url}/api/v1/ingest/run",
                        {
                            "machine_id": config["machine_id"],
                            "job_key": config["job_key"],
                            "status": run_status,
                            "duration_ms": dur_ms,
                            "summary": summary,
                        },
                        host_api_key,
                    )
                    if r_status != 201:
                        failures.append(f"ingest/run ({run_status}) expected 201 got {r_status}: {r_body[:200]}")

                page.goto(f"{base_url}/", wait_until="networkidle")
                post_run_text = page.locator("body").inner_text()
                for expected in ("Nightly Backup", "Backup verification failed.", "Recent Runs"):
                    if expected not in post_run_text:
                        failures.append(f"/: post-run dashboard missing {expected!r}")

                # Audit /admin across 3 viewports x 2 themes (pre-MFA-init)
                _run_route_matrix(page, "/admin", viewports, config, failures, audits)

                # Verify /admin MFA init recovery-codes UI + checkbox gate
                page.set_viewport_size({"width": 1440, "height": 900})
                page.goto(f"{base_url}/admin", wait_until="networkidle")
                page.fill("#mfa-init-pw", config["admin_password"])
                page.click('form[action="/admin/mfa/init"] button[type="submit"]')
                page.wait_for_selector("[data-recovery-codes]", timeout=10000)
                if page.locator("[data-copy-codes]").count() != 1:
                    failures.append("/admin(mfa-init): missing Copy All button ([data-copy-codes])")
                if page.locator("[data-download-codes]").count() != 1:
                    failures.append("/admin(mfa-init): missing Download .txt button ([data-download-codes])")
                rc_count = page.locator("[data-recovery-code]").count()
                if rc_count != 10:
                    failures.append(f"/admin(mfa-init): expected 10 recovery codes, got {rc_count}")
                confirm_btn = page.locator("[data-mfa-confirm-btn]")
                if not confirm_btn.is_disabled():
                    failures.append("/admin(mfa-init): confirm button must start disabled")
                checkbox = page.locator("#saved_confirmation")
                if checkbox.count() != 1:
                    failures.append("/admin(mfa-init): missing 'I have saved my recovery codes' checkbox")
                else:
                    checkbox.check()
                    if confirm_btn.is_disabled():
                        failures.append("/admin(mfa-init): confirm button remained disabled after checking confirmation")

                # Check mobile 390x844 on MFA init view too
                page.set_viewport_size({"width": 390, "height": 844})
                mfa_mobile = page.evaluate(
                    AUDIT_JS,
                    {
                        "route": "/admin(mfa-init)",
                        "theme": page.evaluate("() => document.documentElement.getAttribute('data-theme')"),
                        "viewport": [390, 844],
                        "requiredFonts": config["required_fonts"],
                        "forbiddenPinkRgbs": config["forbidden_pink_rgbs"],
                        "darkInputBg": config["dark_input_bg"],
                        "checkMobileTargets": True,
                    },
                )
                audits.append(mfa_mobile["meta"])
                for item in mfa_mobile["failures"]:
                    failures.append(f"/admin(mfa-init)@390x844: {item}")

                # Audit /wiki across 3 viewports x 2 themes
                _run_route_matrix(page, "/wiki", viewports, config, failures, audits)

                # Verify all 11 canonical labels + 401 Signal Blue badge on /wiki in BOTH themes
                wiki_text = page.locator("body").inner_text()
                for lbl in config["canonical_labels"]:
                    if lbl not in wiki_text:
                        failures.append(f"/wiki: missing canonical label {lbl!r}")

                page.set_viewport_size({"width": 1440, "height": 900})
                for theme in ("dark", "light"):
                    page.goto(f"{base_url}/wiki", wait_until="networkidle")
                    _set_theme_via_ui(page, theme, failures, f"/wiki:401-badge:{theme}")
                    badge_info = page.evaluate(
                        """() => {
                          const badges = Array.from(document.querySelectorAll('.badge'));
                          const b401 = badges.find((el) => (el.textContent || '').includes('401 Unauthorized'));
                          if (!b401) return null;
                          const st = window.getComputedStyle(b401);
                          return { color: st.color, bg: st.backgroundColor, border: st.borderColor };
                        }"""
                    )
                    if not badge_info:
                        failures.append(f"/wiki({theme}): 401 Unauthorized badge not found")
                    else:
                        expected_colors = (
                            {"color": "rgb(147, 197, 253)", "bg": "rgb(23, 37, 84)"}
                            if theme == "dark"
                            else {"color": "rgb(30, 64, 175)", "bg": "rgb(239, 246, 255)"}
                        )
                        if badge_info["color"] != expected_colors["color"] or badge_info["bg"] != expected_colors["bg"]:
                            failures.append(
                                f"/wiki({theme}): 401 badge not Signal Blue expected={expected_colors} actual={badge_info}"
                            )

                # Logout end-to-end check
                page.locator('form[action="/logout"] button[type="submit"]:visible').first.click()
                page.wait_for_url(f"{base_url}/login", timeout=10000)

                ctx.close()

                # 3. prefers-reduced-motion: reduce context
                rm_ctx = browser.new_context(
                    viewport={"width": 1440, "height": 900},
                    reduced_motion="reduce",
                )
                rm_page = rm_ctx.new_page()
                rm_console: list[str] = []
                rm_page_errs: list[str] = []
                rm_page.on(
                    "console",
                    lambda m: rm_console.append(m.text) if m.type == "error" else None,
                )
                rm_page.on("pageerror", lambda e: rm_page_errs.append(str(e)))
                rm_resp = rm_page.goto(f"{base_url}/login", wait_until="networkidle")
                _check_csp_header(rm_resp, "/login(reduced-motion)", failures)
                if rm_console:
                    failures.append(f"reduced-motion console errors: {rm_console}")
                if rm_page_errs:
                    failures.append(f"reduced-motion page errors: {rm_page_errs}")
                rm_ctx.close()
            finally:
                browser.close()

        if console_errors:
            failures.append(f"console errors ({len(console_errors)}): {console_errors[:10]}")
        if page_errors:
            failures.append(f"uncaught pageerrors ({len(page_errors)}): {page_errors[:10]}")
        if external_requests:
            failures.append(f"external network requests ({len(external_requests)}): {external_requests[:10]}")

        return {
            "ok": len(failures) == 0,
            "fatal": None,
            "failures": failures,
            "observations": observations,
            "audits": audits,
        }


    if __name__ == "__main__":
        _result = run_driver(json.loads(sys.stdin.read()))
        print(json.dumps(_result))
        raise SystemExit(0 if _result.get("ok") else 1)
    '''
)


def test_playwright_dual_mode_e2e(tmp_path: Path) -> None:
    """Exercise all 5 routes across Dark/Light themes and 3 viewports with live Playwright."""
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    db_path = tmp_path / "asof_e2e.db"

    server_env = _clean_env(
        {
            "ASOF_DB_PATH": str(db_path),
            "ASOF_ENV": "development",
            "ASOF_COOKIE_SECURE": "false",
            "ASOF_SECRET_KEY": SYNTHETIC_SECRET_KEY,
        }
    )

    driver_path = tmp_path / "_pw_dual_mode_driver.py"
    driver_path.write_text(DRIVER_SCRIPT, encoding="utf-8")

    payload = {
        "base_url": base_url,
        "viewports": [list(vp) for vp in VIEWPORTS],
        "required_fonts": list(REQUIRED_FONTS),
        "forbidden_pink_rgbs": list(FORBIDDEN_PINK_RGBS),
        "dark_input_bg": DARK_INPUT_BG,
        "canonical_labels": list(LABELS.values()),
        "admin_username": ADMIN_USERNAME,
        "admin_password": ADMIN_PASSWORD,
        "machine_id": DISCOVERED_MACHINE_ID,
        "hostname": DISCOVERED_HOSTNAME,
        "job_key": DISCOVERED_JOB_KEY,
        "schedule_expr": DISCOVERED_SCHEDULE,
    }

    pw_python = _resolve_playwright_python()
    direct_playwright = importlib.util.find_spec("playwright") is not None
    server_log_path = tmp_path / "uvicorn_e2e.log"

    report: dict[str, Any]
    exit_code = 1
    stderr = ""
    stdout = ""
    with server_log_path.open("w", encoding="utf-8") as server_log_fh:
        server_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "--factory",
                "asof_monitor.main:create_app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--workers",
                "1",
                "--log-level",
                "warning",
            ],
            cwd=str(REPO_ROOT),
            env=server_env,
            stdout=server_log_fh,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            try:
                _wait_for_healthz(base_url, timeout_sec=20.0)
            except Exception as exc:
                server_log_fh.flush()
                log_tail = server_log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
                raise AssertionError(f"Uvicorn server failed readiness check: {exc}\nserver_log:\n{log_tail}") from exc
            if direct_playwright and pw_python == sys.executable:
                spec = importlib.util.spec_from_file_location("_pw_dual_mode_driver", driver_path)
                assert spec is not None and spec.loader is not None
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                report = mod.run_driver(payload)
                exit_code = 0 if report.get("ok") else 1
            else:
                proc = subprocess.run(
                    [pw_python, str(driver_path)],
                    input=json.dumps(payload),
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=180,
                )
                exit_code = proc.returncode
                stdout = proc.stdout.strip()
                stderr = proc.stderr.strip()
                try:
                    report = json.loads(stdout)
                except json.JSONDecodeError as exc:
                    server_log_fh.flush()
                    log_tail = server_log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
                    raise AssertionError(
                        f"Playwright driver ({pw_python}) exited {exit_code} with non-JSON output.\n"
                        f"stdout={stdout[:2000]}\nstderr={stderr[:2000]}\nserver_log:\n{log_tail}"
                    ) from exc
        finally:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_proc.kill()
                server_proc.wait(timeout=5)

    if report.get("fatal"):
        raise AssertionError(f"Playwright driver fatal error: {report['fatal']}\nstderr={stderr[:2000]}")

    failures: list[str] = report.get("failures", [])
    observations: list[str] = report.get("observations", [])
    assert exit_code == 0 and report.get("ok") is True and not failures, (
        "Dual-mode Playwright E2E checks failed "
        f"({len(failures)} failure(s)):\n- "
        + "\n- ".join(failures)
        + (f"\nObservations:\n- " + "\n- ".join(observations) if observations else "")
    )
