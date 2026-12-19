"""The dashboard as a home-screen web app (D6c): the manifest, the Orto app icons and the one
small script (alerts-worker.js). All served by Orto itself (same origin), no outside files.

alerts-worker.js is the dashboard's ONLY script. As the service worker it shows an alert
(title "Orto" and the short text Orto sent, cut at 140 characters) and a tap opens
/dashboard/ (the web app's start page, inside its scope): never any other address, and it never answers anything by itself. On the
"Alerts on this device" page (the only page whose CSP allows it) the same file asks the
browser for permission, subscribes with Orto's VAPID key and sends the subscription to
Orto with the page's one-time token. It uses no inline code and changes no other page.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

PATH = "/dashboard"
BRAND_DIR = Path(__file__).with_name("brand")
# /dashboard/icon-<key>.png -> the file in app/brand/ (the "Scan line" logo, exported as PNG).
ICON_FILES = {
    "32": "favicon-32.png",
    "180": "apple-touch-icon.png",
    "192": "icon-192.png",
    "512": "icon-512.png",
    "maskable-512": "icon-maskable-512.png",
}

MANIFEST = json.dumps(
    {
        "name": "Orto dashboard",
        "short_name": "Orto",
        "start_url": PATH + "/",  # inside scope (a path outside it makes browsers use "/")
        "scope": PATH + "/",
        "display": "standalone",
        "background_color": "#0b1211",
        "theme_color": "#0b1211",
        "icons": [
            {
                "src": f"{PATH}/icon-192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any",
            },
            {
                "src": f"{PATH}/icon-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any",
            },
            {
                "src": f"{PATH}/icon-maskable-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "maskable",
            },
        ],
    },
    indent=1,
)

WORKER_JS = """\
// Orto alerts (D6c): the dashboard's only script, one small file in two parts.
// 1. As the service worker: show the alert; a tap opens /dashboard/ or its "Waiting for you"
//    page (never anything else).
// 2. On the "Alerts on this device" page only: ask for permission, subscribe this browser
//    and send the subscription to Orto with the page's one-time token.
"use strict";
if (typeof window === "undefined") {
  self.addEventListener("install", function () { self.skipWaiting(); });
  self.addEventListener("activate", function (event) {
    event.waitUntil(self.clients.claim());
  });
  // Every push shows one visible notification (browsers need that: Chrome shows its own
  // generic "updated in the background" note otherwise, and iOS Safari revokes a
  // subscription after a few silent pushes). So there is never a silent "sync" push: a
  // finished thing's alert is REPLACED (same opaque tag) by a quiet outcome note, and a
  // push also closes every shown item alert (tag starts with "w") that is not in "open".
  self.addEventListener("push", function (event) {
    var data = null, body = "Something in Orto needs you. Open the dashboard.";
    try { data = event.data ? event.data.json() : null; } catch (e) { data = null; }
    if (data && typeof data.body === "string" && data.body) { body = data.body.slice(0, 140); }
    var tag = data && typeof data.tag === "string" && /^[a-z0-9]{1,40}$/.test(data.tag) ?
      data.tag : "o" + Date.now();
    var open = data && Array.isArray(data.open) ? data.open.slice(0, 50) : null;
    var quiet = !!(data && data.silent === true);
    event.waitUntil(self.registration.getNotifications().then(function (list) {
      list.forEach(function (n) {
        var item = n.tag && n.tag.charAt(0) === "w";
        var note = !!(n.data && n.data.note);  // an outcome note stays until a later push
        if (item && n.tag !== tag && open && open.indexOf(n.tag) < 0 && !(note && quiet)) {
          n.close();
        }
      });
      return self.registration.showNotification("Orto", {
        body: body, icon: "/dashboard/icon-192.png", tag: tag, renotify: false,
        silent: quiet, data: { page: data && data.page === "waiting" ? "waiting" : "", note: quiet }
      });
    }));
  });
  self.addEventListener("notificationclick", function (event) {
    var page = event.notification.data && event.notification.data.page;
    event.notification.close();  // only the one that was tapped
    event.waitUntil(page === "waiting" ? self.clients.openWindow("/dashboard/waiting") :
      self.clients.openWindow("/dashboard/"));
  });
} else {
  (function () {
    var button = document.getElementById("orto-alerts-on");
    var status = document.getElementById("orto-alerts-status");
    if (!button || !status) { return; }
    function say(text) { status.textContent = text; }
    function bytes(text) {
      var b64 = text.replace(/-/g, "+").replace(/_/g, "/");
      while (b64.length % 4) { b64 += "="; }
      var raw = atob(b64), out = new Uint8Array(raw.length);
      for (var i = 0; i < raw.length; i++) { out[i] = raw.charCodeAt(i); }
      return out;
    }
    function text64(buffer) {
      var raw = "", list = new Uint8Array(buffer);
      for (var i = 0; i < list.length; i++) { raw += String.fromCharCode(list[i]); }
      return btoa(raw).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
    }
    if (!("serviceWorker" in navigator) || !("PushManager" in window) ||
        !("Notification" in window)) {
      say("This browser cannot get alerts. On an iPhone or iPad, first add Orto to the " +
          "home screen (Share, Add to Home Screen), open it from there and log in again.");
      button.disabled = true;
      return;
    }
    button.addEventListener("click", function () {
      button.disabled = true;
      say("Asking this browser...");
      Notification.requestPermission().then(function (answer) {
        if (answer !== "granted") {
          throw new Error("Alerts were not allowed in this browser. Nothing was changed.");
        }
        return navigator.serviceWorker.register("/dashboard/alerts-worker.js",
                                                {scope: "/dashboard/"});
      }).then(function () {
        return navigator.serviceWorker.ready;
      }).then(function (reg) {
        return reg.pushManager.getSubscription().then(function (old) {
          return old ? old.unsubscribe() : true;
        }).then(function () {
          return reg.pushManager.subscribe({
            userVisibleOnly: true, applicationServerKey: bytes(button.dataset.key)
          });
        });
      }).then(function (sub) {
        var form = new URLSearchParams();
        form.set("csrf", button.dataset.csrf);
        form.set("confirm", button.dataset.token);
        form.set("endpoint", sub.endpoint);
        form.set("p256dh", text64(sub.getKey("p256dh")));
        form.set("auth", text64(sub.getKey("auth")));
        return fetch("/dashboard/alerts/add", {
          method: "POST", body: form, credentials: "same-origin", redirect: "error"
        });
      }).then(function (response) {
        return response.text().then(function (text) { say(text.slice(0, 300)); });
      }).catch(function (error) {
        say((error && error.message) || "Alerts could not be turned on. Nothing was changed.");
      });
    });
  })();
}
"""


@lru_cache(maxsize=len(ICON_FILES))
def icon_png(key: str) -> bytes:
    """One of the Orto app icons (a fixed file shipped with Orto; only the names above)."""
    return (BRAND_DIR / ICON_FILES[key]).read_bytes()


def device_label(user_agent: str | None) -> str:
    """A plain name for a device from its browser's User-Agent (no other detail kept)."""
    ua = (user_agent or "").lower()
    for word, name in (
        ("iphone", "iPhone"),
        ("ipad", "iPad"),
        ("android", "Android phone"),
        ("windows", "Windows PC"),
        ("macintosh", "Mac"),
        ("linux", "Linux PC"),
    ):
        if word in ua:
            break
    else:
        name = "Device"
    for word, browser in (
        ("edg/", "Edge"),
        ("firefox", "Firefox"),
        ("chrome", "Chrome"),
        ("safari", "Safari"),
    ):
        if word in ua:
            return f"{name}, {browser}"
    return name


SUGGEST_JS = """\
// Orto suggestions: the dashboard's second small script (same server, nothing inline).
// Under an Add box it shows what is ALREADY in the system and matches what you type (at most
// 5), and switches the Add button off while the typed value is already used. The page works
// without it: the server refuses a used value too.
"use strict";
(function () {
  var cache = {};
  var base = "/dashboard/suggest";
  function setup(input) {
    var kind = input.getAttribute("data-sg-kind");
    var part = input.getAttribute("data-sg-part") || "";
    var list = document.getElementById(input.getAttribute("data-sg-list"));
    var note = document.getElementById(input.getAttribute("data-sg-note"));
    var form = input.form;
    var button = form ? form.querySelector("[data-sg-submit]") : null;
    var timer = 0;
    var last = "";
    function clear() {
      while (list.firstChild) { list.removeChild(list.firstChild); }
      list.hidden = true;
      if (note) { note.hidden = true; }
      if (button) { button.disabled = false; }
    }
    function show(items, typed) {
      if (typed !== last) { return; }
      clear();
      if (!items.length) { return; }
      var used = false;
      items.forEach(function (item) {
        var li = document.createElement("li");
        li.className = "sg-opt";
        var text = document.createElement("span");
        text.textContent = item.text;
        var badge = document.createElement("span");
        badge.className = "sg-badge";
        badge.textContent = "Already in system";
        li.appendChild(text);
        li.appendChild(badge);
        list.appendChild(li);
        if (item.exact) { used = true; }
      });
      list.hidden = false;
      if (used) {
        if (note) { note.hidden = false; }
        if (button) { button.disabled = true; }
      }
    }
    function ask() {
      var typed = input.value.replace(/\\s+/g, " ").trim();
      last = typed;
      if (!typed || typed.length > 60) { clear(); return; }
      var key = kind + "|" + part + "|" + typed.toLowerCase();
      if (Object.prototype.hasOwnProperty.call(cache, key)) { show(cache[key], typed); return; }
      var url = base + "?kind=" + encodeURIComponent(kind) + "&q=" + encodeURIComponent(typed) +
        (part ? "&part=" + encodeURIComponent(part) : "");
      fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (r) { return r.ok ? r.json() : { items: [] }; })
        .then(function (data) {
          var items = Array.isArray(data.items) ? data.items.slice(0, 5) : [];
          cache[key] = items;
          show(items, typed);
        })
        .catch(function () { clear(); });
    }
    input.addEventListener("input", function () {
      window.clearTimeout(timer);
      timer = window.setTimeout(ask, 150);
    });
    input.addEventListener("keydown", function (event) {
      if (event.key === "Escape") { list.hidden = true; }
    });
  }
  var boxes = document.querySelectorAll("input[data-sg-kind]");
  for (var i = 0; i < boxes.length; i++) { setup(boxes[i]); }
})();
"""


SHOWPW_JS = """\
// Orto "Show" button: next to every password or PIN box. Click it to see what you typed,
// click again to hide it. Same server, nothing inline. Without the script the page works the same.
"use strict";
(function () {
  var inputs = document.querySelectorAll('input[type="password"]');
  for (var i = 0; i < inputs.length; i++) {
    (function (input) {
      var box = document.createElement("div");
      box.className = "pwbox";
      input.parentNode.insertBefore(box, input);
      box.appendChild(input);
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pwshow";
      btn.textContent = "Show";
      btn.setAttribute("aria-pressed", "false");
      btn.setAttribute("aria-label", "Show what I typed");
      btn.addEventListener("click", function () {
        var show = input.type === "password";
        input.type = show ? "text" : "password";
        btn.textContent = show ? "Hide" : "Show";
        btn.setAttribute("aria-pressed", show ? "true" : "false");
        btn.setAttribute("aria-label", show ? "Hide what I typed" : "Show what I typed");
      });
      box.appendChild(btn);
    })(inputs[i]);
  }
  // Never leave a shown password on screen when the page is left or restored.
  window.addEventListener("pageshow", function () {
    var all = document.querySelectorAll("input.pwshown, .pwbox input");
    for (var j = 0; j < all.length; j++) { if (all[j].type === "text" && all[j].name && /pass|pin/i.test(all[j].name)) all[j].type = "password"; }
    var btns = document.querySelectorAll("button.pwshow");
    for (var k = 0; k < btns.length; k++) { btns[k].textContent = "Show"; btns[k].setAttribute("aria-pressed", "false"); }
  });
})();
"""
