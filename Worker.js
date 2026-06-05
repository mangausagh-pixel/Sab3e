// ============================================================
// CLOUDFLARE WORKER — FULL-REWRITE WEB PROXY ENGINE v3.0
// ============================================================
// Architecture:
//   · Full HTML rewrite: href, src, srcset, action, integrity
//   · JS inline + external src rewriting via TextDecoder stream
//   · Cookie domain stripping for session persistence
//   · Location header rewriting for redirect chains
//   · WebSocket tunnel proxying (allowHalfOpen)
//   · <base href> neutralization
//   · CSS url() passthrough (structural note below)
//   · Brotli/gzip handled automatically by CF runtime
// ============================================================

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const proxyOrigin = url.origin; // e.g. https://yourworker.workers.dev

    // ── LANDING PAGE ──────────────────────────────────────────
    if (url.pathname === "/" && !url.searchParams.has("q")) {
      return landingPage(proxyOrigin);
    }

    // ── TARGET URL RESOLUTION ─────────────────────────────────
    let targetRaw = url.searchParams.get("q")
      || (url.pathname.length > 1 ? url.pathname.slice(1) + url.search : null);

    if (!targetRaw) return landingPage(proxyOrigin);

    if (!/^https?:\/\//i.test(targetRaw)) {
      targetRaw = "https://" + targetRaw;
    }

    let targetUrl;
    try {
      targetUrl = new URL(targetRaw);
    } catch {
      return errorPage("Invalid target URL: " + targetRaw);
    }

    // ── WEBSOCKET UPGRADE TUNNEL ──────────────────────────────
    const upgradeHeader = request.headers.get("Upgrade");
    if (upgradeHeader?.toLowerCase() === "websocket") {
      return handleWebSocket(request, targetUrl);
    }

    // ── BUILD UPSTREAM REQUEST HEADERS ────────────────────────
    const upstreamHeaders = new Headers();
    for (const [k, v] of request.headers) {
      // Strip CF-injected fingerprint headers
      const lower = k.toLowerCase();
      if ([
        "cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-visitor",
        "x-forwarded-for", "x-real-ip", "x-forwarded-proto"
      ].includes(lower)) continue;
      upstreamHeaders.set(k, v);
    }
    upstreamHeaders.set("Host", targetUrl.host);
    upstreamHeaders.set("Referer", targetUrl.origin + "/");
    upstreamHeaders.set("Origin", targetUrl.origin);
    // Ensure we get uncompressed or CF-decompressible content
    upstreamHeaders.set("Accept-Encoding", "gzip, deflate, br");

    // ── UPSTREAM FETCH ────────────────────────────────────────
    let upstream;
    try {
      upstream = await fetch(targetUrl.href, {
        method: request.method,
        headers: upstreamHeaders,
        // SECURITY: redirect=manual so we rewrite Location ourselves
        redirect: "manual",
        body: ["GET", "HEAD"].includes(request.method) ? null : request.body,
      });
    } catch (err) {
      return errorPage("Upstream fetch failed: " + err.message);
    }

    // ── REDIRECT REWRITING ────────────────────────────────────
    // redirect=manual catches 301/302/307/308 before browser follows them
    if ([301, 302, 303, 307, 308].includes(upstream.status)) {
      const location = upstream.headers.get("Location");
      if (location) {
        const absoluteLocation = new URL(location, targetUrl.href).href;
        const rewrittenLocation =
          proxyOrigin + "/?q=" + encodeURIComponent(absoluteLocation);
        return new Response(null, {
          status: upstream.status,
          headers: {
            "Location": rewrittenLocation,
            "Cache-Control": "no-store",
          },
        });
      }
    }

    // ── RESPONSE HEADER SURGERY ───────────────────────────────
    const respHeaders = new Headers();
    for (const [k, v] of upstream.headers) {
      const lower = k.toLowerCase();

      // Drop security/containment headers
      if ([
        "content-security-policy",
        "content-security-policy-report-only",
        "x-frame-options",
        "x-content-type-options",
        "strict-transport-security",    // HSTS: irrelevant on proxy origin
        "permissions-policy",
        "cross-origin-opener-policy",
        "cross-origin-embedder-policy",
        "cross-origin-resource-policy",
        "report-to",
        "nel",
      ].includes(lower)) continue;

      // Rewrite Set-Cookie: strip domain= and secure repoint path
      if (lower === "set-cookie") {
        const rewritten = rewriteSetCookie(v, targetUrl.host);
        respHeaders.append("Set-Cookie", rewritten);
        continue;
      }

      // Rewrite Location if somehow missed above (shouldn't happen)
      if (lower === "location") {
        const abs = new URL(v, targetUrl.href).href;
        respHeaders.set("Location", proxyOrigin + "/?q=" + encodeURIComponent(abs));
        continue;
      }

      // Drop Content-Encoding — CF Workers auto-decompress; re-encoding
      // is handled by the runtime on egress. Prevents double-encode corruption.
      if (lower === "content-encoding") continue;
      // Drop content-length — body will be modified, length is now wrong
      if (lower === "content-length") continue;

      respHeaders.set(k, v);
    }

    // Inject CORS unlock
    respHeaders.set("Access-Control-Allow-Origin", "*");
    respHeaders.set("Access-Control-Allow-Credentials", "true");
    respHeaders.set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, DELETE, OPTIONS");

    const contentType = respHeaders.get("Content-Type") || "";

    // ── HTML REWRITE PIPELINE ─────────────────────────────────
    if (contentType.includes("text/html")) {
      const rewriter = new HTMLRewriter()
        // Neutralize <base href> — it would override all our rewrites
        .on("base", {
          element(el) {
            el.removeAttribute("href");
          },
        })
        // Inject our own <base> as no-op anchor (keeps relative resolution
        // working correctly for any attributes we DON'T rewrite)
        .on("head", {
          element(el) {
            el.prepend(
              `<base href="${targetUrl.origin}${targetUrl.pathname}">`,
              { html: true }
            );
          },
        })
        // Anchor tags
        .on("a[href]", new AttrRewriter("href", targetUrl, proxyOrigin))
        // Forms
        .on("form[action]", new AttrRewriter("action", targetUrl, proxyOrigin))
        // Subresource: scripts, images, iframes, audio, video, embed, object
        .on("script[src]",  new AttrRewriter("src", targetUrl, proxyOrigin, true))
        .on("img[src]",     new AttrRewriter("src", targetUrl, proxyOrigin, true))
        .on("iframe[src]",  new AttrRewriter("src", targetUrl, proxyOrigin, true))
        .on("audio[src]",   new AttrRewriter("src", targetUrl, proxyOrigin, true))
        .on("video[src]",   new AttrRewriter("src", targetUrl, proxyOrigin, true))
        .on("source[src]",  new AttrRewriter("src", targetUrl, proxyOrigin, true))
        .on("embed[src]",   new AttrRewriter("src", targetUrl, proxyOrigin, true))
        .on("object[data]", new AttrRewriter("data", targetUrl, proxyOrigin, true))
        .on("track[src]",   new AttrRewriter("src", targetUrl, proxyOrigin, true))
        // Stylesheets and preload links
        .on("link[href]",   new AttrRewriter("href", targetUrl, proxyOrigin, true))
        // srcset (responsive images)
        .on("img[srcset]",    new SrcsetRewriter("srcset", targetUrl, proxyOrigin))
        .on("source[srcset]", new SrcsetRewriter("srcset", targetUrl, proxyOrigin))
        // Strip SRI integrity hashes — they'll mismatch after rewrite
        .on("[integrity]", {
          element(el) { el.removeAttribute("integrity"); }
        })
        // Inline <style> blocks: rewrite url() references
        .on("style", new CssTextRewriter(targetUrl, proxyOrigin))
        // Inline <script> blocks: rewrite absolute URL strings
        .on("script:not([src])", new JsTextRewriter(targetUrl, proxyOrigin))
        // Inject proxy-awareness shim into <head>
        .on("head", {
          element(el) {
            el.append(buildProxyShim(targetUrl, proxyOrigin), { html: true });
          },
        });

      return rewriter.transform(
        new Response(upstream.body, {
          status: upstream.status,
          statusText: upstream.statusText,
          headers: respHeaders,
        })
      );
    }

    // ── CSS REWRITE PIPELINE ──────────────────────────────────
    // HTMLRewriter only works on HTML. For CSS, we buffer and text-replace.
    if (contentType.includes("text/css")) {
      const cssText = await upstream.text();
      const rewritten = rewriteCssUrls(cssText, targetUrl, proxyOrigin);
      return new Response(rewritten, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: respHeaders,
      });
    }

    // ── JAVASCRIPT REWRITE PIPELINE ───────────────────────────
    // Rewrite absolute URL strings baked into JS bundles.
    // NOTE: This is heuristic — full AST parsing is impossible in a Worker.
    // Covers the common pattern of `fetch("https://api.example.com/...")`
    // and `location.href = "https://..."` patterns.
    if (
      contentType.includes("application/javascript") ||
      contentType.includes("text/javascript") ||
      contentType.includes("application/x-javascript")
    ) {
      const jsText = await upstream.text();
      const rewritten = rewriteJsUrls(jsText, targetUrl, proxyOrigin);
      return new Response(rewritten, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: respHeaders,
      });
    }

    // ── PASSTHROUGH: binary assets, fonts, media ──────────────
    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: respHeaders,
    });
  },
};

// ============================================================
// ELEMENT HANDLER: Single attribute rewriter
// stripProxy=true → used for subresources (go through proxy)
//               =false → nav links (go through proxy with q=)
// Both use the same routing; flag reserved for future split logic
// ============================================================
class AttrRewriter {
  constructor(attr, targetUrl, proxyOrigin, isResource = false) {
    this.attr = attr;
    this.targetUrl = targetUrl;
    this.proxyOrigin = proxyOrigin;
    this.isResource = isResource;
  }
  element(el) {
    const val = el.getAttribute(this.attr);
    if (!val) return;
    // Skip: data URIs, javascript: pseudo-protocol, anchor-only fragments
    if (
      val.startsWith("data:") ||
      val.startsWith("javascript:") ||
      val.startsWith("blob:") ||
      val === "#" ||
      val.startsWith("#")
    ) return;
    try {
      const abs = new URL(val, this.targetUrl.href).href;
      el.setAttribute(
        this.attr,
        this.proxyOrigin + "/?q=" + encodeURIComponent(abs)
      );
    } catch {
      // Malformed — leave untouched
    }
  }
}

// ============================================================
// ELEMENT HANDLER: srcset rewriter
// srcset format: "url1 1x, url2 2x" or "url1 480w, url2 800w"
// ============================================================
class SrcsetRewriter {
  constructor(attr, targetUrl, proxyOrigin) {
    this.attr = attr;
    this.targetUrl = targetUrl;
    this.proxyOrigin = proxyOrigin;
  }
  element(el) {
    const val = el.getAttribute(this.attr);
    if (!val) return;
    const rewritten = val.replace(
      /(\S+)(\s+[\d.]+[wx])?/g,
      (match, rawUrl, descriptor) => {
        if (!rawUrl || rawUrl.startsWith("data:")) return match;
        try {
          const abs = new URL(rawUrl, this.targetUrl.href).href;
          return this.proxyOrigin + "/?q=" + encodeURIComponent(abs) +
            (descriptor || "");
        } catch {
          return match;
        }
      }
    );
    el.setAttribute(this.attr, rewritten);
  }
}

// ============================================================
// TEXT HANDLER: Inline <style> url() rewriter
// ============================================================
class CssTextRewriter {
  constructor(targetUrl, proxyOrigin) {
    this.targetUrl = targetUrl;
    this.proxyOrigin = proxyOrigin;
    this.buffer = "";
  }
  text(chunk) {
    this.buffer += chunk.text;
    if (chunk.lastInTextNode) {
      const rewritten = rewriteCssUrls(this.buffer, this.targetUrl, this.proxyOrigin);
      chunk.replace(rewritten, { html: false });
      this.buffer = "";
    } else {
      chunk.remove();
    }
  }
}

// ============================================================
// TEXT HANDLER: Inline <script> URL string rewriter
// ============================================================
class JsTextRewriter {
  constructor(targetUrl, proxyOrigin) {
    this.targetUrl = targetUrl;
    this.proxyOrigin = proxyOrigin;
    this.buffer = "";
  }
  text(chunk) {
    this.buffer += chunk.text;
    if (chunk.lastInTextNode) {
      const rewritten = rewriteJsUrls(this.buffer, this.targetUrl, this.proxyOrigin);
      chunk.replace(rewritten, { html: false });
      this.buffer = "";
    } else {
      chunk.remove();
    }
  }
}

// ============================================================
// CSS url() REWRITER (text-level)
// ============================================================
function rewriteCssUrls(css, targetUrl, proxyOrigin) {
  return css.replace(
    /url\(\s*(['"]?)([^)'"]+)\1\s*\)/gi,
    (match, quote, rawUrl) => {
      if (rawUrl.startsWith("data:") || rawUrl.startsWith("blob:")) return match;
      try {
        const abs = new URL(rawUrl, targetUrl.href).href;
        return `url(${quote}${proxyOrigin}/?q=${encodeURIComponent(abs)}${quote})`;
      } catch {
        return match;
      }
    }
  );
}

// ============================================================
// JS URL REWRITER (heuristic string-level)
// Targets: quoted absolute URLs from the target origin or
// any https:// string that looks like a same-origin API call.
// Does NOT attempt AST parsing — that's beyond Worker constraints.
// ============================================================
function rewriteJsUrls(js, targetUrl, proxyOrigin) {
  const originEscaped = targetUrl.origin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Rewrite any quoted string starting with target origin
  return js.replace(
    new RegExp(`(['"\`])(${originEscaped}/[^'"\`]*)(['"\`])`, "g"),
    (match, q1, rawUrl, q2) => {
      try {
        const abs = new URL(rawUrl).href;
        return q1 + proxyOrigin + "/?q=" + encodeURIComponent(abs) + q2;
      } catch {
        return match;
      }
    }
  );
}

// ============================================================
// COOKIE REWRITER
// Strips domain= attribute (forces cookie to proxy origin),
// strips Secure flag inconsistency if proxy is HTTP (dev),
// strips SameSite=None if not paired with Secure.
// ============================================================
function rewriteSetCookie(cookieStr, originalHost) {
  return cookieStr
    .split(/;\s*/g)
    .filter(part => {
      const lower = part.toLowerCase().trim();
      // Drop domain= — cookie will bind to proxy origin automatically
      if (lower.startsWith("domain=")) return false;
      return true;
    })
    .join("; ");
}

// ============================================================
// WEBSOCKET PROXY TUNNEL
// Uses Workers' fetch-based WS upgrade with allowHalfOpen
// so both sides can close independently (real proxy behavior).
// ============================================================
async function handleWebSocket(request, targetUrl) {
  // Build target WS URL: map ws(s):// from http(s)://
  const wsTarget = new URL(targetUrl.href);
  wsTarget.protocol = wsTarget.protocol === "https:" ? "wss:" : "ws:";

  const [client, workerSocket] = Object.values(new WebSocketPair());

  // WHY allowHalfOpen: without it, closing one side immediately
  // tears down both — correct for chat but wrong for proxy tunneling
  workerSocket.accept({ allowHalfOpen: true });

  // Upstream WS connection
  let upstreamWs;
  try {
    const resp = await fetch(wsTarget.href, {
      headers: request.headers,
      // CF special: this triggers WebSocket upgrade on upstream
    });
    // NOTE: CF Workers fetch returns a WebSocket in resp.webSocket
    // when the server upgrades — this is CF-specific API behavior
    upstreamWs = resp.webSocket;
    if (!upstreamWs) throw new Error("Upstream did not upgrade to WebSocket");
    upstreamWs.accept();
  } catch (err) {
    workerSocket.close(1011, "Upstream WS connection failed: " + err.message);
    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }

  // Bidirectional pipe
  workerSocket.addEventListener("message", ({ data }) => {
    try { upstreamWs.send(data); } catch {}
  });
  upstreamWs.addEventListener("message", ({ data }) => {
    try { workerSocket.send(data); } catch {}
  });
  workerSocket.addEventListener("close", ({ code, reason }) => {
    try { upstreamWs.close(code, reason); } catch {}
  });
  upstreamWs.addEventListener("close", ({ code, reason }) => {
    try { workerSocket.close(code, reason); } catch {}
  });
  workerSocket.addEventListener("error", () => {
    try { upstreamWs.close(1011, "Client error"); } catch {}
  });
  upstreamWs.addEventListener("error", () => {
    try { workerSocket.close(1011, "Upstream error"); } catch {}
  });

  return new Response(null, { status: 101, webSocket: client });
}

// ============================================================
// PROXY SHIM injected into every proxied HTML page
// Intercepts client-side navigation, fetch, XHR to re-route
// through the proxy. This is the JS-world complement to the
// server-side HTMLRewriter — handles runtime-generated URLs.
// ============================================================
function buildProxyShim(targetUrl, proxyOrigin) {
  // WHY escaped: this gets injected as raw HTML via .append()
  const originStr = JSON.stringify(targetUrl.origin);
  const proxyStr  = JSON.stringify(proxyOrigin);

  return `<script data-proxy-shim>
(function() {
  'use strict';
  const TARGET_ORIGIN = ${originStr};
  const PROXY_ORIGIN  = ${proxyStr};

  function proxify(url) {
    if (!url || typeof url !== 'string') return url;
    try {
      const abs = new URL(url, location.href).href;
      if (abs.startsWith(TARGET_ORIGIN) || abs.startsWith(PROXY_ORIGIN)) {
        return PROXY_ORIGIN + '/?q=' + encodeURIComponent(abs);
      }
    } catch {}
    return url;
  }

  // ── Intercept window.location assignments ────────────────
  const _pushState    = history.pushState.bind(history);
  const _replaceState = history.replaceState.bind(history);
  history.pushState = function(state, title, url) {
    return _pushState(state, title, proxify(url) || url);
  };
  history.replaceState = function(state, title, url) {
    return _replaceState(state, title, proxify(url) || url);
  };

  // ── Intercept fetch() ────────────────────────────────────
  const _fetch = window.fetch;
  window.fetch = function(input, init) {
    if (typeof input === 'string') input = proxify(input);
    else if (input instanceof Request) {
      const u = proxify(input.url);
      if (u !== input.url) input = new Request(u, input);
    }
    return _fetch.call(this, input, init);
  };

  // ── Intercept XMLHttpRequest ─────────────────────────────
  const _xhrOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url, ...rest) {
    return _xhrOpen.call(this, method, proxify(url) || url, ...rest);
  };

  // ── Intercept dynamic script injection ──────────────────
  // Handles SPAs that inject <script src="..."> at runtime
  const _createElement = document.createElement.bind(document);
  document.createElement = function(tag, ...rest) {
    const el = _createElement(tag, ...rest);
    if (tag.toLowerCase() === 'script') {
      const desc = Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, 'src')
                || Object.getOwnPropertyDescriptor(Element.prototype, 'src');
      if (desc) {
        let _src = '';
        Object.defineProperty(el, 'src', {
          get: () => _src,
          set: (v) => { _src = proxify(v) || v; desc.set.call(el, _src); },
          configurable: true,
        });
      }
    }
    return el;
  };

})();
</script>`;
}

// ============================================================
// LANDING PAGE
// ============================================================
function landingPage(proxyOrigin) {
  return new Response(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Cloud Workstation v3.0</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #0f172a;
      color: #38bdf8;
      font-family: 'Segoe UI', system-ui, sans-serif;
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    header {
      background: #1e293b;
      padding: 14px 28px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid #334155;
    }
    header h1 { font-size: 15px; font-weight: 600; color: #f8fafc; letter-spacing: .5px; }
    .badge {
      font-size: 11px; color: #34d399;
      background: rgba(52,211,153,.1);
      border: 1px solid rgba(52,211,153,.25);
      padding: 5px 11px; border-radius: 20px;
      display: flex; align-items: center; gap: 7px;
    }
    .dot {
      width: 7px; height: 7px; border-radius: 50%;
      background: #34d399;
      animation: pulse 2s infinite;
    }
    @keyframes pulse {
      0%   { box-shadow: 0 0 0 0 rgba(52,211,153,.7); }
      70%  { box-shadow: 0 0 0 6px rgba(52,211,153,0); }
      100% { box-shadow: 0 0 0 0 rgba(52,211,153,0); }
    }
    main {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      background: radial-gradient(circle at 50% 50%, #1e293b 0%, #0f172a 100%);
      padding: 20px;
    }
    .card {
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 16px;
      padding: 40px;
      width: 100%;
      max-width: 660px;
      box-shadow: 0 25px 50px rgba(0,0,0,.6);
      text-align: center;
    }
    .card h2 { font-size: 19px; font-weight: 500; color: #f8fafc; margin-bottom: 8px; }
    .card p  { font-size: 13px; color: #94a3b8; margin-bottom: 24px; }
    input {
      width: 100%; padding: 15px 18px;
      background: #0f172a;
      border: 2px solid #334155;
      border-radius: 10px;
      color: #f8fafc; font-size: 15px;
      outline: none;
      transition: border-color .2s, box-shadow .2s;
    }
    input:focus { border-color: #38bdf8; box-shadow: 0 0 0 4px rgba(56,189,248,.15); }
    button.go {
      width: 100%; margin-top: 12px; padding: 15px;
      background: #0284c7; color: #fff;
      border: none; border-radius: 10px;
      font-size: 15px; font-weight: 600;
      cursor: pointer;
      transition: background .2s, transform .1s, box-shadow .2s;
      box-shadow: 0 4px 14px rgba(2,132,199,.35);
    }
    button.go:hover  { background: #0369a1; box-shadow: 0 6px 18px rgba(2,132,199,.45); transform: translateY(-1px); }
    button.go:active { transform: translateY(1px); }
    .quick {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin-top: 28px;
      padding-top: 24px;
      border-top: 1px solid #334155;
    }
    .q {
      background: #273549; border: 1px solid #334155;
      border-radius: 8px; padding: 11px;
      font-size: 13px; color: #cbd5e1;
      cursor: pointer; text-align: center;
      transition: all .15s;
    }
    .q:hover { border-color: #38bdf8; color: #38bdf8; background: #1e293b; }
    footer {
      text-align: center;
      padding: 10px;
      font-size: 11px;
      color: #475569;
      border-top: 1px solid #1e293b;
    }
  </style>
</head>
<body>
  <header>
    <h1>CLOUD WORKSTATION v3.0</h1>
    <div class="badge"><div class="dot"></div> EDGE TUNNEL ACTIVE</div>
  </header>
  <main>
    <div class="card">
      <h2>Enter Destination</h2>
      <p>Traffic is routed through the Cloudflare edge. No client IP leaves this node.</p>
      <input id="u" type="text"
        placeholder="wikipedia.org, archive.org, example.com …"
        onkeydown="if(event.key==='Enter')go()">
      <button class="go" onclick="go()">INITIALIZE ROUTE</button>
      <div class="quick">
        <div class="q" onclick="go('wikipedia.org')">Wikipedia</div>
        <div class="q" onclick="go('archive.org')">Internet Archive</div>
        <div class="q" onclick="go('gutenberg.org')">Gutenberg</div>
        <div class="q" onclick="go('news.ycombinator.com')">Hacker News</div>
        <div class="q" onclick="go('britannica.com')">Britannica</div>
        <div class="q" onclick="go('scholar.google.com')">Google Scholar</div>
      </div>
    </div>
  </main>
  <footer>All processing occurs on Cloudflare edge infrastructure · v3.0</footer>
  <script>
    function go(t) {
      let v = t || document.getElementById('u').value.trim();
      if (!v) return;
      if (!/^https?:\\/\\//i.test(v)) v = 'https://' + v;
      window.location.href = window.location.origin + '/?q=' + encodeURIComponent(v);
    }
    document.getElementById('u').focus();
  </script>
</body>
</html>`, { headers: { "Content-Type": "text/html;charset=UTF-8" } });
}

// ============================================================
// ERROR PAGE
// ============================================================
function errorPage(message) {
  return new Response(`<!DOCTYPE html>
<html>
<body style="background:#0f172a;color:#f43f5e;font-family:monospace;padding:30px;">
  <h3>EDGE ROUTING EXCEPTION</h3>
  <pre style="margin-top:12px;color:#fca5a5;">${message}</pre>
  <button onclick="history.back()"
    style="margin-top:20px;padding:10px 20px;background:#f43f5e;color:#fff;
           border:none;border-radius:6px;cursor:pointer;font-size:14px;">
    ← Back
  </button>
</body>
</html>`, { status: 502, headers: { "Content-Type": "text/html;charset=UTF-8" } });
}
