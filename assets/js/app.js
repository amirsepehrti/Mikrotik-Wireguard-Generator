/* app.js — WireGuard ⇄ MikroTik config generator
 * Vanilla JS, no framework. Depends on: wireguard.js, iputils.js, i18n.js,
 * vendor/qrcode-generator.js, vendor/jszip.min.js
 */
(function () {
  "use strict";

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var t = function (k) { return window.I18N.t(k); };

  // ---------- state ----------
  var state = {
    server: { priv: "", pub: "" },
    clients: [] // { name, ip, priv, pub, psk }
  };

  // ---------- helpers ----------
  function val(id) { return $("#" + id).value.trim(); }
  function intVal(id) { return parseInt($("#" + id).value, 10); }

  function sanitizeFilename(s) {
    return String(s).replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/^_+|_+$/g, "") || "config";
  }
  function sanitizeComment(s) { return String(s).replace(/["\r\n]/g, "").trim(); }
  function sanitizeJsonStr(s) { return String(s).replace(/['"\r\n]/g, "").trim(); }

  function readSettings() {
    return {
      endpointHost: val("endpointHost"),
      listenPort: val("listenPort"),
      ifaceName: val("ifaceName") || "wg0",
      wgCidr: val("wgCidr"),
      serverIp: val("serverIp"),
      firstClientIp: val("firstClientIp"),
      clientCount: Math.max(1, intVal("clientCount") || 1),
      namePrefix: val("namePrefix") || "wire",
      tunnelMode: val("tunnelMode"),
      extraAllowed: val("extraAllowed"),
      wanIface: val("wanIface") || "ether1",
      dns: val("dns"),
      mtu: val("mtu"),
      keepalive: val("keepalive"),
      usePsk: $("#usePsk").checked,
      keyMode: val("serverKeyMode")
    };
  }

  function showError(msg) {
    var el = $("#formError");
    if (!msg) { el.hidden = true; el.textContent = ""; return false; }
    el.hidden = false; el.textContent = msg; return true;
  }

  // ---------- validation ----------
  function validate(s) {
    var IP = window.IPUtils;
    if (!s.endpointHost) return t("errEndpoint");
    var port = parseInt(s.listenPort, 10);
    if (!(port >= 1 && port <= 65535)) return t("errPort");
    var net = IP.parseCidr(s.wgCidr);
    if (!net) return t("errCidr");
    if (!IP.isValidIp(s.serverIp) || !IP.ipInCidr(s.serverIp, s.wgCidr)) return t("errServerIp");
    if (!IP.isValidIp(s.firstClientIp) || !IP.ipInCidr(s.firstClientIp, s.wgCidr)) return t("errFirstIp");
    var firstInt = IP.ipToInt(s.firstClientIp);
    var lastInt = firstInt + s.clientCount - 1;
    // must stay inside subnet and below the broadcast address
    if (lastInt >= net.broadcast) return t("errCount");
    if (s.keyMode === "existing" && !val("serverPub")) return t("errServerPub");
    if (s.tunnelMode === "full" && !/^[A-Za-z0-9._<>-]+$/.test(s.wanIface)) return t("errWan");
    return null;
  }

  // ---------- key management ----------
  function ensureServerKeys(forceNew) {
    var mode = val("serverKeyMode");
    if (mode === "existing") {
      state.server.pub = val("serverPub");
      state.server.priv = ""; // not needed / not known
      return;
    }
    if (forceNew || !state.server.priv) {
      var kp = wireguard.generateKeypair();
      state.server.priv = kp.privateKey;
      state.server.pub = kp.publicKey;
      $("#serverPriv").value = kp.privateKey;
      $("#serverPub").value = kp.publicKey;
    } else {
      // honor manual edits to the private key field
      var pv = val("serverPriv");
      if (pv && pv !== state.server.priv) {
        var pub = wireguard.publicFromPrivate(pv);
        if (pub) { state.server.priv = pv; state.server.pub = pub; $("#serverPub").value = pub; }
      }
    }
  }

  function syncClients(s, forceNewAll) {
    var IP = window.IPUtils;
    var firstInt = IP.ipToInt(s.firstClientIp);
    var want = s.clientCount;

    // resize
    while (state.clients.length > want) state.clients.pop();
    while (state.clients.length < want) state.clients.push(null);

    for (var i = 0; i < want; i++) {
      var c = state.clients[i];
      if (!c || forceNewAll) {
        var kp = wireguard.generateKeypair();
        var defaultName = s.namePrefix + "-" + (i + 1);
        c = {
          name: (c && c.name) ? c.name : defaultName,
          priv: kp.privateKey,
          pub: kp.publicKey,
          psk: kp.preSharedKey
        };
        // if name was auto and prefix changed, refresh it
        state.clients[i] = c;
      }
      c.ip = IP.intToIp(firstInt + i);
    }
  }

  // ---------- config text builders ----------
  function allowedIps(s) {
    if (s.tunnelMode === "full") return "0.0.0.0/0";
    var parts = [s.wgCidr];
    if (s.extraAllowed) {
      s.extraAllowed.split(",").forEach(function (p) {
        p = p.trim();
        if (p && parts.indexOf(p) === -1) parts.push(p);
      });
    }
    return parts.join(", ");
  }

  // true when the client DNS points at the router's own tunnel IP
  function dnsViaRouter(s) {
    if (!s.dns) return false;
    return s.dns.split(",").map(function (x) { return x.trim(); }).indexOf(s.serverIp) !== -1;
  }

  function buildClientConf(c, s) {
    var L = [];
    L.push("[Interface]");
    L.push("# " + c.name);
    L.push("PrivateKey = " + c.priv);
    L.push("Address = " + c.ip + "/32");
    if (s.dns) L.push("DNS = " + s.dns);
    if (s.mtu) L.push("MTU = " + s.mtu);
    L.push("");
    L.push("[Peer]");
    L.push("PublicKey = " + state.server.pub);
    if (s.usePsk) L.push("PresharedKey = " + c.psk);
    L.push("AllowedIPs = " + allowedIps(s));
    L.push("Endpoint = " + s.endpointHost + ":" + s.listenPort);
    if (s.keepalive) L.push("PersistentKeepalive = " + s.keepalive);
    return L.join("\n");
  }

  function buildServerScript(s) {
    var IP = window.IPUtils;
    var net = IP.parseCidr(s.wgCidr);
    var L = [];
    var existing = (s.keyMode === "existing");

    L.push("# ===== WireGuard setup for MikroTik (RouterOS v7) =====");
    L.push("# Interface: " + s.ifaceName + "  |  Port: " + s.listenPort + "  |  Subnet: " + s.wgCidr);
    L.push("# Generated by the WireGuard ⇄ MikroTik generator");
    L.push("");

    if (!existing) {
      L.push("/interface wireguard");
      L.push('add name=' + s.ifaceName + ' listen-port=' + s.listenPort +
        (s.mtu ? ' mtu=' + s.mtu : '') + ' private-key="' + state.server.priv + '"');
      L.push("");
      L.push("/ip address");
      L.push('add address=' + s.serverIp + '/' + net.prefix + ' interface=' + s.ifaceName + ' comment="WireGuard"');
      L.push("");
      L.push("/ip firewall filter");
      L.push('add chain=input action=accept protocol=udp dst-port=' + s.listenPort +
        ' comment="Allow WireGuard"');
      L.push("# NOTE: if your input chain ends with a drop rule, move this accept ABOVE it.");
      if (s.tunnelMode === "full") {
        L.push("");
        L.push("/ip firewall nat");
        L.push('add chain=srcnat action=masquerade src-address=' + s.wgCidr +
          ' out-interface=' + s.wanIface + ' comment="WireGuard NAT"');
        L.push("/ip firewall filter");
        L.push('add chain=forward action=accept src-address=' + s.wgCidr + ' comment="Allow WireGuard forward"');
      }
      if (dnsViaRouter(s)) {
        L.push("");
        L.push("# Router acts as DNS for clients (DNS = " + s.serverIp + ")");
        L.push("/ip dns");
        L.push("set allow-remote-requests=yes");
        L.push("/ip firewall filter");
        L.push('add chain=input action=accept protocol=udp dst-port=53 in-interface=' + s.ifaceName + ' comment="Allow DNS from WireGuard"');
        L.push('add chain=input action=accept protocol=tcp dst-port=53 in-interface=' + s.ifaceName + ' comment="Allow DNS from WireGuard"');
      }
      L.push("");
    } else {
      L.push("# Existing server selected — only peers are added below.");
      L.push("# (Server interface, IP address and firewall are assumed to be configured.)");
      L.push("");
    }

    L.push("/interface wireguard peers");
    state.clients.forEach(function (c) {
      L.push('add interface=' + s.ifaceName +
        ' public-key="' + c.pub + '"' +
        (s.usePsk ? ' preshared-key="' + c.psk + '"' : '') +
        ' allowed-address=' + c.ip + '/32' +
        ' comment="' + sanitizeComment(c.name) + '"');
    });
    return L.join("\n");
  }

  function getRestBase() {
    var scheme = val("routerScheme") || "https";
    var host = val("routerHost") || "192.168.88.1";
    var port = val("routerPort");
    return scheme + "://" + host + (port ? ":" + port : "");
  }

  function buildRestSteps(s) {
    var IP = window.IPUtils;
    var net = IP.parseCidr(s.wgCidr);
    var steps = [];
    var existing = (s.keyMode === "existing");

    if (!existing) {
      var ifBody = { name: s.ifaceName, "listen-port": String(s.listenPort), "private-key": state.server.priv };
      if (s.mtu) ifBody.mtu = String(s.mtu);
      steps.push({ label: "interface", path: "/rest/interface/wireguard", body: ifBody });
      steps.push({ label: "ip-address", path: "/rest/ip/address", body: { address: s.serverIp + "/" + net.prefix, interface: s.ifaceName, comment: "WireGuard" } });
      steps.push({ label: "firewall", path: "/rest/ip/firewall/filter", body: { chain: "input", action: "accept", protocol: "udp", "dst-port": String(s.listenPort), comment: "Allow WireGuard" } });
      if (s.tunnelMode === "full") {
        steps.push({ label: "nat", path: "/rest/ip/firewall/nat", body: { chain: "srcnat", action: "masquerade", "src-address": s.wgCidr, "out-interface": s.wanIface, comment: "WireGuard NAT" } });
        steps.push({ label: "forward", path: "/rest/ip/firewall/filter", body: { chain: "forward", action: "accept", "src-address": s.wgCidr, comment: "Allow WireGuard forward" } });
      }
      if (dnsViaRouter(s)) {
        steps.push({ method: "POST", label: "dns-allow-remote", path: "/rest/ip/dns/set", body: { "allow-remote-requests": "yes" } });
        steps.push({ label: "firewall-dns-udp", path: "/rest/ip/firewall/filter", body: { chain: "input", action: "accept", protocol: "udp", "dst-port": "53", "in-interface": s.ifaceName, comment: "Allow DNS from WireGuard" } });
        steps.push({ label: "firewall-dns-tcp", path: "/rest/ip/firewall/filter", body: { chain: "input", action: "accept", protocol: "tcp", "dst-port": "53", "in-interface": s.ifaceName, comment: "Allow DNS from WireGuard" } });
      }
    }
    state.clients.forEach(function (c) {
      var body = { interface: s.ifaceName, "public-key": c.pub, "allowed-address": c.ip + "/32", comment: sanitizeJsonStr(c.name) };
      if (s.usePsk) body["preshared-key"] = c.psk;
      steps.push({ label: "peer " + c.name, path: "/rest/interface/wireguard/peers", body: body });
    });
    return steps;
  }

  function buildCurl(s) {
    var base = getRestBase();
    var user = val("routerUser") || "admin";
    var pass = val("routerPass") || "PASSWORD";
    var steps = buildRestSteps(s);
    var L = [];
    L.push("# RouterOS v7 REST API must be enabled: /ip service> enable www-ssl (https) or www (http)");
    L.push('SRV="' + base + '"');
    L.push('U="' + user + '"; P="' + pass.replace(/"/g, '') + '"');
    L.push("");
    steps.forEach(function (st) {
      L.push("# " + st.label);
      L.push("curl -k -u \"$U:$P\" -X " + (st.method || "PUT") + " \"$SRV" + st.path + "\" \\");
      L.push("  -H 'content-type: application/json' \\");
      L.push("  -d '" + JSON.stringify(st.body) + "'");
      L.push("");
    });
    return L.join("\n");
  }

  // ---------- QR ----------
  function drawQr(canvas, text) {
    var qr;
    try { qr = qrcode(0, "M"); qr.addData(text); qr.make(); }
    catch (e) { qr = qrcode(0, "L"); qr.addData(text); qr.make(); }
    var count = qr.getModuleCount();
    var cell = Math.max(3, Math.round(260 / (count + 8)));
    var margin = cell * 4;
    var dim = cell * count + margin * 2;
    canvas.width = dim; canvas.height = dim;
    var ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, dim, dim);
    ctx.fillStyle = "#000000";
    for (var r = 0; r < count; r++) {
      for (var col = 0; col < count; col++) {
        if (qr.isDark(r, col)) ctx.fillRect(margin + col * cell, margin + r * cell, cell, cell);
      }
    }
  }

  // ---------- download ----------
  function downloadBlob(filename, blob) {
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1500);
  }
  function downloadText(filename, text) {
    downloadBlob(filename, new Blob([text], { type: "text/plain;charset=utf-8" }));
  }

  // ---------- code blocks: highlight, wrap, fold ----------
  var SECRET_KEY = /^(private-key|preshared-key|PrivateKey|PresharedKey|P|Pass)$/;
  var JSON_SECRET = /(&quot;(?:private-key|preshared-key)&quot;:&quot;)([^&]*)(&quot;)/g;
  var TOKEN = /("(?:[^"\\]|\\.)*"|'[^']*')|(^\/[a-z0-9\/ -]*$)|\b(add|set|remove|curl|Send)\b|([A-Za-z$][\w.-]*)(=)/g;
  var FOLD_LINES = 40;

  function hlLine(kind, line) {
    if (/^\s*#/.test(line)) return '<span class="hl-c">' + escHtml(line) + "</span>";
    if (kind === "conf") {
      if (/^\s*\[[^\]]+\]\s*$/.test(line)) return '<span class="hl-m">' + escHtml(line) + "</span>";
      var m = line.match(/^(\s*)([A-Za-z]+)(\s*=\s*)(.*)$/);
      if (!m) return escHtml(line);
      var v = escHtml(m[4]);
      v = SECRET_KEY.test(m[2]) ? '<span class="secret">' + v + "</span>" : '<span class="hl-n">' + v + "</span>";
      return m[1] + '<span class="hl-k">' + escHtml(m[2]) + "</span>" + escHtml(m[3]) + v;
    }
    var out = "", last = 0, mm, secretNext = false;
    TOKEN.lastIndex = 0;
    while ((mm = TOKEN.exec(line))) {
      out += escHtml(line.slice(last, mm.index));
      if (mm[1]) {
        var str = escHtml(mm[1]).replace(JSON_SECRET, '$1<span class="secret">$2</span>$3');
        out += '<span class="hl-s' + (secretNext ? " secret" : "") + '">' + str + "</span>";
        secretNext = false;
      } else if (mm[2]) out += '<span class="hl-m">' + escHtml(mm[2]) + "</span>";
      else if (mm[3]) out += '<span class="hl-v">' + mm[3] + "</span>";
      else if (mm[4]) { out += '<span class="hl-k">' + escHtml(mm[4]) + "</span>="; secretNext = SECRET_KEY.test(mm[4]); }
      last = TOKEN.lastIndex;
      if (!mm[0].length) TOKEN.lastIndex++;
    }
    return out + escHtml(line.slice(last));
  }

  // put highlighted text into a <pre>; long blocks start folded (a button unfolds them — no scrollbars)
  function setCode(el, kind, text) {
    text = String(text);
    // one block per source line: wrapped continuation lines get a hanging indent;
    // the newline stays inside the block so textContent (used by Copy) is the exact text
    var src = text.split("\n");
    el.innerHTML = src.map(function (l, i) {
      return '<span class="ln">' + hlLine(kind, l) + (i < src.length - 1 ? "\n" : "") + "</span>";
    }).join("");
    if (el.classList.contains("client-conf")) return;
    var lines = text.split("\n").length;
    if (lines <= FOLD_LINES) {
      el.classList.remove("folded");
      if (el._foldBtn) el._foldBtn.hidden = true;
      return;
    }
    if (!el._foldBtn) {
      var b = document.createElement("button");
      b.type = "button"; b.className = "btn btn-sm fold-btn";
      (el.parentNode.classList.contains("codewrap") ? el.parentNode : el).insertAdjacentElement("afterend", b);
      b.addEventListener("click", function () { el._expanded = !el._expanded; applyFold(el); });
      el._foldBtn = b;
    }
    el._lines = lines;
    el._foldBtn.hidden = false;
    applyFold(el);
  }
  function applyFold(el) {
    el.classList.toggle("folded", !el._expanded);
    el._foldBtn.textContent = el._expanded ? t("btnShowLess") : fmt(t("btnShowAll"), { n: el._lines });
  }

  var toastTimer;
  function toast(msg) {
    var el = $("#toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.remove("show"); }, 3200);
  }

  // ---------- rendering ----------
  var renderedCount = -1;
  function renderClients(s, animate) {
    var wrap = $("#clients");
    if (animate === undefined) animate = (state.clients.length !== renderedCount);
    renderedCount = state.clients.length;
    wrap.innerHTML = "";
    if (!state.clients.length) {
      wrap.innerHTML = '<p class="empty">' + t("emptyClients") + "</p>";
      return;
    }
    state.clients.forEach(function (c, idx) {
      var conf = buildClientConf(c, s);
      var card = document.createElement("div");
      card.className = "client" + (animate ? "" : " no-anim");
      card.dataset.idx = idx;
      if (animate) card.style.animationDelay = Math.min(idx, 12) * 45 + "ms";
      card.innerHTML =
        '<div class="client-head">' +
          '<input class="client-name" type="text" value="' + escapeAttr(c.name) + '" />' +
          '<span class="client-ip">' + c.ip + "</span>" +
        "</div>" +
        '<div class="qr-box" title="' + escAttr(t("qrEnlarge")) + '"><canvas></canvas></div>' +
        '<pre class="client-conf"></pre>' +
        '<div class="client-actions">' +
          '<button class="btn" data-act="conf">' + t("cDownloadConf") + "</button>" +
          '<button class="btn" data-act="qr">' + t("cDownloadQr") + "</button>" +
          '<button class="btn" data-act="copy">' + t("cCopy") + "</button>" +
          '<button class="btn" data-act="regen">' + t("cRegen") + "</button>" +
        "</div>";
      wrap.appendChild(card);
      setCode(card.querySelector(".client-conf"), "conf", conf);
      drawQr(card.querySelector("canvas"), conf);
    });
  }

  function escAttr(s) { return escHtml(s); }
  function escapeAttr(s) { return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;"); }

  function renderDeploy(s) {
    setCode($("#serverScript"), "rsc", buildServerScript(s));
    setCode($("#curlScript"), "sh", buildCurl(s));
  }

  // default the bulk-rename base to the active profile name (falls back to the prefix)
  function syncBulkName(force) {
    var el = $("#bulkName");
    if (!el) return;
    if (force || !el.value.trim()) {
      el.value = (lsGet(LS_ACTIVE) || "").trim() || val("namePrefix") || "client";
    }
  }
  // rename every client to "<base>-<n>" — this is also what becomes the MikroTik peer comment
  function bulkRename() {
    if (!state.clients.length) return;
    var base = ($("#bulkName").value || "").trim() || (lsGet(LS_ACTIVE) || "").trim() || val("namePrefix") || "client";
    state.clients.forEach(function (c, i) { c.name = base + "-" + (i + 1); });
    var s = readSettings();
    renderClients(s, false);
    renderDeploy(s);
  }

  // ---------- main build ----------
  function build(forceNew) {
    var s = readSettings();
    var err = validate(s);
    if (err) { showError(err); return false; }
    showError(null);

    ensureServerKeys(forceNew);
    syncClients(s, forceNew);
    renderClients(s, forceNew ? true : undefined);
    renderDeploy(s);
    agentInvalidate();
    $("#downloadAllBtn").disabled = false;
    persistWorking();
    return true;
  }

  // rebuild text/QR without making new keys (for live setting tweaks)
  function rebuild() {
    if (!state.clients.length) return;
    build(false);
  }

  // ---------- push (browser → router) ----------
  function logPush(msg) {
    var el = $("#pushLog");
    el.textContent += msg + "\n";
    el.scrollTop = el.scrollHeight;
  }

  async function pushToRouter() {
    var s = readSettings();
    var err = validate(s);
    if (err) { $("#pushLog").textContent = err; return; }
    if (!state.clients.length) build(false);

    var scheme = val("routerScheme") || "https";
    var base = getRestBase();

    $("#pushLog").textContent = "";
    // an HTTPS page (e.g. GitHub Pages) cannot call an HTTP router → blocked outright
    if (location.protocol === "https:" && scheme === "http") {
      logPush("✗ " + t("pushMixedContent"));
      logPush("→ " + t("pushTipCors"));
      return;
    }

    logPush(t("pushStart"));
    var user = val("routerUser") || "admin";
    var pass = val("routerPass") || "";
    var auth = "Basic " + btoa(user + ":" + pass);
    var steps = buildRestSteps(s);

    for (var i = 0; i < steps.length; i++) {
      var st = steps[i];
      logPush("→ " + st.label);
      try {
        var res = await fetch(base + st.path, {
          method: st.method || "PUT",
          headers: { "Content-Type": "application/json", "Authorization": auth },
          body: JSON.stringify(st.body)
        });
        var txt = await res.text();
        logPush(res.ok ? "  ✓ ok" : "  ✗ HTTP " + res.status + " " + txt.slice(0, 160));
      } catch (e) {
        logPush("  ✗ " + e.message + " — " + t("pushBlocked"));
        if (scheme === "https") logPush("  1) " + t("pushTipCert") + " " + base + "/rest");
        logPush("  2) " + t("pushTipCors"));
        return;
      }
    }
    logPush(t("pushDone"));
  }

  // ---------- direct apply through the local agent (mtagent) ----------
  var agent = { available: false, transports: [], plan: null };

  function fmt(str, o) {
    return String(str).replace(/\{(\w+)\}/g, function (m, k) { return (o && o[k] !== undefined) ? o[k] : m; });
  }
  function escHtml(x) {
    return String(x == null ? "" : x).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  // desired state for the agent — mirrors buildServerScript()
  function buildAgentSpec(s) {
    var IP = window.IPUtils;
    var net = IP.parseCidr(s.wgCidr);
    var R = [];
    var add = function (kind, props) { R.push({ kind: kind, props: props }); };
    if (s.keyMode !== "existing") {
      var ifp = { name: s.ifaceName, "listen-port": String(s.listenPort), "private-key": state.server.priv };
      if (s.mtu) ifp.mtu = String(s.mtu);
      add("wg-interface", ifp);
      add("ip-address", { address: s.serverIp + "/" + net.prefix, interface: s.ifaceName, comment: "WireGuard" });
      add("firewall-filter", { chain: "input", action: "accept", protocol: "udp", "dst-port": String(s.listenPort), comment: "Allow WireGuard" });
      if (s.tunnelMode === "full") {
        add("firewall-nat", { chain: "srcnat", action: "masquerade", "src-address": s.wgCidr, "out-interface": s.wanIface, comment: "WireGuard NAT" });
        add("firewall-filter", { chain: "forward", action: "accept", "src-address": s.wgCidr, comment: "Allow WireGuard forward" });
      }
      if (dnsViaRouter(s)) {
        add("dns", { "allow-remote-requests": "yes" });
        add("firewall-filter", { chain: "input", action: "accept", protocol: "udp", "dst-port": "53", "in-interface": s.ifaceName, comment: "Allow DNS from WireGuard" });
        add("firewall-filter", { chain: "input", action: "accept", protocol: "tcp", "dst-port": "53", "in-interface": s.ifaceName, comment: "Allow DNS from WireGuard" });
      }
    } else {
      add("wg-interface-check", { name: s.ifaceName, "public-key": state.server.pub });
    }
    state.clients.forEach(function (c) {
      var p = { interface: s.ifaceName, "public-key": c.pub, "allowed-address": c.ip + "/32", comment: sanitizeComment(c.name) };
      if (s.usePsk) p["preshared-key"] = c.psk;
      add("wg-peer", p);
    });
    return { resources: R };
  }

  function agentRouter(withPassword) {
    var r = {
      transport: val("agentTransport") || "rest",
      scheme: val("routerScheme") || "https",
      host: val("routerHost"),
      port: val("routerPort") || null,
      user: val("routerUser") || "admin",
      fingerprint: val("agentFingerprint")
    };
    if (withPassword) r.password = $("#routerPass").value;
    return r;
  }
  function agentOptions() {
    return {
      backup: $("#optBackup").checked,
      rollback_on_error: $("#optRollback").checked,
      place_before_drop: $("#optPlaceBefore").checked
    };
  }
  function agentLog(msg, reset) {
    var el = $("#agentLog");
    if (reset) el.textContent = "";
    if (msg) { el.textContent += msg + "\n"; el.scrollTop = el.scrollHeight; }
  }
  function agentBusy(on, btn) {
    if (agent.busyBtn) agent.busyBtn.classList.remove("busy");
    agent.busyBtn = on && btn ? btn : null;
    if (agent.busyBtn) agent.busyBtn.classList.add("busy");
    ["#agentTestBtn", "#agentPlanBtn"].forEach(function (id) { $(id).disabled = on || !agent.available; });
    $("#agentApplyBtn").disabled = on || !agent.available || !agentPlanApplicable();
  }
  function agentPlanApplicable() {
    var p = agent.plan;
    return !!(p && p.summary.conflict === 0 && (p.summary.create + p.summary.update) > 0);
  }
  // fingerprint of everything a plan depends on (settings, keys, router, options)
  function agentSignature() {
    try {
      return JSON.stringify([buildAgentSpec(readSettings()), agentRouter(true), agentOptions()]);
    } catch (e) { return ""; }
  }
  // a real settings / credential change makes the previewed plan stale
  function agentInvalidate() {
    if (!agent.plan) return;
    if (agent.planSig && agent.planSig === agentSignature()) return;
    agent.plan = null;
    $("#agentPlan").hidden = true;
    $("#agentApplyBtn").disabled = true;
  }

  async function agentCall(path, payload) {
    var res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-MTAgent": "1" },
      body: JSON.stringify(payload)
    });
    var body;
    try { body = await res.json(); } catch (e) { body = { error: "HTTP " + res.status }; }
    return { status: res.status, body: body };
  }

  function renderAgentStatus() {
    var el = $("#agentStatus");
    if (agent.available) {
      el.className = "agent-status ok";
      el.textContent = fmt(t("agentOk"), { v: agent.version, t: agent.transports.join(", ") });
    } else {
      el.className = "agent-status warn";
      el.innerHTML = t("agentMissing");
    }
    var miss = $("#liveAgentMissing");
    miss.hidden = agent.available;
    if (!agent.available) miss.innerHTML = t("agentMissing");
    $("#liveRefreshBtn").disabled = !agent.available || live.busy;
    $("#liveAuto").disabled = !agent.available;
    var sshOpt = $("#agentTransport option[value=ssh]");
    if (sshOpt) sshOpt.disabled = agent.available && agent.transports.indexOf("ssh") === -1;
    agentBusy(false);
  }

  async function detectAgent() {
    agent.available = false;
    if (location.protocol === "http:" || location.protocol === "https:") {
      try {
        var r = await fetch("/api/health", { cache: "no-store" });
        if (r.ok) {
          var j = await r.json();
          if (j && j.agent === "mtagent") {
            agent.available = true; agent.version = j.version; agent.transports = j.transports || ["rest"];
          }
        }
      } catch (e) { /* not served by the agent */ }
    }
    renderAgentStatus();
  }

  function agentPrecheck() {
    var s = readSettings();
    var err = validate(s);
    if (err) { agentLog("✗ " + err, true); return null; }
    if (!state.clients.length) build(false);
    if (!val("routerHost")) { agentLog("✗ " + t("errRouterHost"), true); return null; }
    if (val("agentTransport") === "ssh" && agent.transports.indexOf("ssh") === -1) {
      agentLog("✗ " + t("agentNoSsh"), true); return null;
    }
    return readSettings();
  }

  async function agentTest() {
    if (!agentPrecheck()) return;
    agentBusy(true, $("#agentTestBtn"));
    agentLog(t("agentConnecting"), true);
    try {
      var r = await agentCall("/api/test", { router: agentRouter(true) });
      if (r.status !== 200) { agentLog("✗ " + (r.body.error || r.status)); return; }
      var i = r.body.router;
      agentLog("✓ " + fmt(t("agentTestOk"), { id: i.identity, v: i.version, b: i.board, tr: i.transport }));
      if (i.tls_fingerprint) agentLog("  TLS sha256: " + i.tls_fingerprint);
      if (i.ssh_fingerprint) agentLog("  SSH host key: " + i.ssh_fingerprint);
      if (r.body.wireguard_interfaces && r.body.wireguard_interfaces.length)
        agentLog("  WireGuard: " + r.body.wireguard_interfaces.join(", "));
      if (r.body.wan_guess) {
        agentLog("  " + fmt(t("agentWanGuess"), { w: r.body.wan_guess }));
        if (!val("wanIface")) { $("#wanIface").value = r.body.wan_guess; rebuild(); }
        else if (val("wanIface") !== r.body.wan_guess && val("tunnelMode") === "full")
          agentLog("  ⚠ " + fmt(t("agentWanDiffers"), { w: r.body.wan_guess, f: val("wanIface") }));
      }
    } catch (e) {
      agentLog("✗ " + e.message);
    } finally { agentBusy(false); }
  }

  function renderPlan(plan) {
    var box = $("#agentPlan");
    var rows = plan.items.map(function (it, k) {
      return '<tr class="act-' + escHtml(it.action) + '" style="animation-delay:' + Math.min(k, 20) * 25 + 'ms"><td><span class="pill">' + escHtml(t("act_" + it.action)) +
        "</span></td><td>" + escHtml(it.label) + '</td><td class="reason">' + escHtml(it.reason) + "</td></tr>";
    }).join("");
    var sm = plan.summary;
    var html = '<p class="plan-summary">' + escHtml(fmt(t("agentSummary"), { c: sm.create, u: sm.update, s: sm.skip, x: sm.conflict })) + "</p>";
    (plan.warnings || []).forEach(function (w) { html += '<p class="hint warn">⚠ ' + escHtml(w) + "</p>"; });
    html += '<div class="plan-scroll"><table class="plan-table"><tbody>' + rows + "</tbody></table></div>";
    if (sm.conflict) html += '<p class="hint warn">' + escHtml(t("agentConflicts")) + "</p>";
    else if (!(sm.create + sm.update)) html += '<p class="hint">' + escHtml(t("agentNothing")) + "</p>";
    box.innerHTML = html;
    box.hidden = false;
  }

  async function agentPlan() {
    var s = agentPrecheck();
    if (!s) return;
    agent.plan = null;
    agentBusy(true, $("#agentPlanBtn"));
    agentLog(t("agentConnecting"), true);
    try {
      var r = await agentCall("/api/plan", { router: agentRouter(true), spec: buildAgentSpec(s), options: agentOptions() });
      if (r.status !== 200) { agentLog("✗ " + (r.body.error || r.status)); $("#agentPlan").hidden = true; return; }
      var i = r.body.router;
      agentLog("✓ " + fmt(t("agentTestOk"), { id: i.identity, v: i.version, b: i.board, tr: i.transport }));
      agent.plan = r.body.plan;
      agent.planSig = agentSignature();
      renderPlan(agent.plan);
    } catch (e) {
      agentLog("✗ " + e.message);
    } finally { agentBusy(false); }
  }

  async function agentApply() {
    var s = agentPrecheck();
    if (!s || !agentPlanApplicable()) return;
    var sm = agent.plan.summary;
    if (!window.confirm(fmt(t("agentConfirm"), { n: sm.create + sm.update, h: val("routerHost") }))) return;
    agentBusy(true, $("#agentApplyBtn"));
    agentLog(t("agentApplying"), true);
    try {
      var r = await agentCall("/api/apply", { router: agentRouter(true), spec: buildAgentSpec(s), options: agentOptions(), confirm: true });
      (r.body.log || []).forEach(function (l) { agentLog(l); });
      if (r.body.backup) agentLog(t("agentBackup") + " " + r.body.backup);
      if (r.status === 200 && r.body.ok) agentLog("✓ " + t("agentApplied"));
      else {
        agentLog("✗ " + t("agentFailed") + " " + (r.body.error || r.status));
        if (r.body.rolled_back) agentLog("↺ " + t("agentRolledBack"));
      }
    } catch (e) {
      agentLog("✗ " + e.message);
    } finally {
      agent.plan = null;
      $("#agentPlan").hidden = true;
      agentBusy(false);
    }
  }

  // ---------- live router status (read-only, /api/wireguard) ----------
  var live = { data: null, error: "", busy: false, at: null, timer: null };

  function ago(sec) {
    if (sec == null) return t("st_never");
    if (sec < 5) return t("agoNow");
    if (sec < 60) return fmt(t("agoS"), { n: sec });
    if (sec < 3600) return fmt(t("agoM"), { n: Math.floor(sec / 60) });
    if (sec < 86400) return fmt(t("agoH"), { n: Math.floor(sec / 3600) });
    return fmt(t("agoD"), { n: Math.floor(sec / 86400) });
  }
  function hbytes(n) {
    if (n == null) return "–";
    var u = ["B", "KiB", "MiB", "GiB", "TiB"], i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + " " + u[i];
  }
  function chip(cls, html) { return '<span class="chip' + (cls ? " " + cls : "") + '">' + html + "</span>"; }

  function liveSkeleton() {
    $("#liveOut").innerHTML = '<div class="skeleton sm"></div><div class="skeleton"></div><div class="skeleton"></div>' +
      '<p class="hint">' + escHtml(t("liveReading")) + "</p>";
  }

  async function liveRefresh(silent) {
    if (live.busy) return;
    if (!agent.available) { renderAgentStatus(); return; }
    var err = !val("routerHost") ? t("errRouterHost")
      : (val("agentTransport") === "ssh" && agent.transports.indexOf("ssh") === -1) ? t("agentNoSsh") : "";
    if (err) { live.error = err; renderLive(false); return; }
    live.busy = true;
    var btn = $("#liveRefreshBtn");
    btn.classList.add("busy"); btn.disabled = true;
    if (!live.data && !silent) liveSkeleton();
    try {
      var r = await agentCall("/api/wireguard", { router: agentRouter(true) });
      if (r.status !== 200 || !r.body.ok) {
        live.error = r.body.error || ("HTTP " + r.status);
        liveAutoStop(); // never keep retrying with wrong credentials
      } else {
        live.data = r.body; live.error = ""; live.at = new Date();
      }
    } catch (e) {
      live.error = e.message; liveAutoStop();
    } finally {
      live.busy = false;
      btn.classList.remove("busy"); btn.disabled = !agent.available;
      renderLive(!silent);
    }
  }

  function liveAutoStop() {
    clearInterval(live.timer); live.timer = null;
    $("#liveAuto").checked = false;
  }
  function liveAutoSync() {
    clearInterval(live.timer); live.timer = null;
    if (!$("#liveAuto").checked) return;
    live.timer = setInterval(function () {
      var tab = document.querySelector(".tab.active");
      if (document.visibilityState === "visible" && tab && tab.dataset.tab === "live") liveRefresh(true);
    }, 10000);
    liveRefresh(true);
  }

  function peerMatches(p, q) {
    if (!q) return true;
    return [p.comment, p.name, p["allowed-address"], p["public-key"], p["current-endpoint-address"], p["endpoint-address"]]
      .some(function (x) { return x && String(x).toLowerCase().indexOf(q) !== -1; });
  }

  function renderPeer(p, k) {
    var name = p.comment || p.name || ((p["public-key"] || "").slice(0, 10) + "…");
    var when = p.status === "disabled" ? t("st_disabled") : ago(p.handshake_seconds);
    var ep = p["current-endpoint-address"] || p["endpoint-address"] || "";
    var epPort = p["current-endpoint-port"] || p["endpoint-port"];
    if (ep && epPort && epPort !== "0") ep += ":" + epPort;
    var sub = ['<span class="mono">' + escHtml(p["allowed-address"] || "—") + "</span>"];
    if (ep) sub.push('<span class="mono">⇄ ' + escHtml(ep) + "</span>");
    if (p.rx != null || p.tx != null) sub.push("<span>rx " + hbytes(p.rx) + " · tx " + hbytes(p.tx) + "</span>");
    if (p.has_psk !== null) sub.push("<span>" + (p.has_psk ? "🔒 " + escHtml(t("livePsk")) : escHtml(t("liveNoPsk"))) + "</span>");
    sub.push('<span class="mono" title="' + escAttr(p["public-key"] || "") + '">🔑 ' + escHtml((p["public-key"] || "").slice(0, 12)) + "…</span>");
    return '<div class="peer st-' + escAttr(p.status) + '" style="animation-delay:' + Math.min(k, 20) * 30 + 'ms">' +
      '<span class="dot" title="' + escAttr(t("st_" + p.status)) + '"></span>' +
      '<span class="peer-name">' + escHtml(name) + "</span>" +
      '<span class="peer-when" title="' + escAttr(t("st_" + p.status)) + '">' + escHtml(when) + "</span>" +
      '<div class="peer-sub">' + sub.join("") + "</div></div>";
  }

  function renderLive(animate) {
    var out = $("#liveOut");
    var html = live.error ? '<p class="error">✗ ' + escHtml(live.error) + "</p>" : "";
    var d = live.data;
    $("#liveFilter").hidden = !(d && d.wireguard.totals.peers);
    if (!d) { out.innerHTML = html; return; }
    var r = d.router, wg = d.wireguard, tt = wg.totals;
    var q = val("liveFilter").toLowerCase();
    html += '<div class="live-head"><div class="live-router"><b>' + escHtml(r.identity) + "</b> · RouterOS " +
      escHtml(r.version) + " · " + escHtml(r.board) + " · " + escHtml(r.transport) + "</div>" +
      '<span class="live-time">' + escHtml(fmt(t("liveUpdated"), { t: live.at.toLocaleTimeString() })) + "</span></div>";
    var parts = fmt(t("liveTotals"), { i: "\u0001" + tt.interfaces + "\u0002", p: "\u0001" + tt.peers + "\u0002", o: "\u0001" + tt.online + "\u0002" }).split(" · ");
    html += '<div class="chips">' + parts.map(function (x, k) {
      return chip(k === 2 && tt.online ? "ok" : "", escHtml(x).replace("\u0001", "<b>").replace("\u0002", "</b>"));
    }).join("") + "</div>";
    var epName = wg.endpoint && (wg.endpoint.dns_name || wg.endpoint.public_address);
    if (epName) {
      html += '<div class="live-endpoint"><span>' + escHtml(fmt(t("liveEndpoint"), { e: "\u0001" })).replace("\u0001", "<code>" + escHtml(epName) + "</code>") +
        '</span><button class="btn btn-sm" type="button" data-live="endpoint" data-ep="' + escAttr(epName) + '">' + escHtml(t("liveUseEndpoint")) + "</button></div>";
    }
    if (!wg.interfaces.length) html += '<p class="live-empty">' + escHtml(t("liveEmpty")) + "</p>";
    wg.interfaces.forEach(function (i, k) {
      var state_ = i.disabled === "true" ? "liveDisabled" : (i.running === "true" ? "liveRunning" : "liveNotRunning");
      var port = i["listen-port"] || "?";
      var meta = chip(state_ === "liveRunning" ? "ok" : "", escHtml(t(state_))) +
        chip("", "UDP <b>" + escHtml(port) + "</b>") + (i.mtu ? chip("", "MTU <b>" + escHtml(i.mtu) + "</b>") : "") +
        (i.addresses || []).map(function (a) { return chip("", '<b class="mono">' + escHtml(a) + "</b>"); }).join("");
      var fw = i.firewall || {};
      var fwCls, fwTxt;
      if (fw.accept && !fw.blocked_by) { fwCls = "ok"; fwTxt = fmt(t("liveFwOk"), { p: port }); }
      else if (fw.blocked_by) { fwCls = "miss"; fwTxt = fmt(t(fw.accept ? "liveFwBelow" : "liveFwMissing"), { p: port, b: fw.blocked_by }); }
      else { fwCls = "bad"; fwTxt = fmt(t("liveFwMissing"), { p: port }); }
      var c = i.counts || {}, total = (i.peers || []).length;
      var dist = total ? '<div class="dist">' + ["online", "idle", "never", "disabled"].map(function (st) {
        return c[st] ? '<i class="d-' + st + '" style="width:' + (100 * c[st] / total) + '%" title="' + escAttr(t("st_" + st) + ": " + c[st]) + '"></i>' : "";
      }).join("") + "</div>" : "";
      var shown = (i.peers || []).filter(function (p) { return peerMatches(p, q); });
      var peers = total ? (shown.length ? shown.map(renderPeer).join("") : '<p class="live-empty">' + escHtml(t("liveNoMatch")) + "</p>")
        : '<p class="live-empty">' + escHtml(t("liveNoPeers")) + "</p>";
      var sg = i.suggest;
      var free = !sg ? escHtml(t("liveNoAddr")) : sg.next_free ? escHtml(fmt(t("liveFree"), { ip: sg.next_free, n: sg.free_after })) : escHtml(fmt(t("liveNoFree"), { c: sg.cidr }));
      html += '<div class="wg-iface" style="animation-delay:' + k * 70 + 'ms">' +
        '<div class="wg-iface-head"><span class="wg-iface-name">' + escHtml(i.name) + '</span><div class="wg-iface-meta">' + meta + "</div></div>" +
        (i["public-key"] ? '<div class="wg-key"><span>' + escHtml(i["public-key"]) + '</span><button class="btn btn-sm" type="button" data-live="copy" data-text="' +
          escAttr(i["public-key"]) + '" title="' + escAttr(t("liveCopyKey")) + '">' + escHtml(t("btnCopy")) + "</button></div>" : "") +
        '<div class="fw ' + fwCls + '">' + (fwCls === "ok" ? "✓ " : "⚠ ") + escHtml(fwTxt) + "</div>" +
        dist + '<div class="peers">' + peers + "</div>" +
        '<div class="wg-iface-foot"><span class="wg-free">' + free + '</span><button class="btn btn-sm" type="button" data-live="use" data-idx="' + k + '"' +
        (sg && sg.next_free ? "" : " disabled") + ">" + escHtml(t("liveUseServer")) + "</button></div></div>";
    });
    if (wg.orphan_peers && wg.orphan_peers.length) html += '<p class="hint warn">⚠ ' + escHtml(fmt(t("liveOrphans"), { n: wg.orphan_peers.length })) + "</p>";
    out.classList.toggle("no-anim", !animate);
    out.innerHTML = html;
  }

  // fill the generator so new clients go to this existing server without IP or key collisions
  function liveUseServer(idx) {
    var i = live.data && live.data.wireguard.interfaces[idx];
    if (!i || !i.suggest || !i.suggest.next_free) return;
    var sg = i.suggest;
    if (!window.confirm(fmt(t("liveUseConfirm"), { n: i.name }))) return;
    $("#ifaceName").value = i.name;
    if (i["listen-port"]) $("#listenPort").value = i["listen-port"];
    if (i.mtu) $("#mtu").value = i.mtu;
    $("#wgCidr").value = sg.cidr;
    $("#serverIp").value = sg.server_ip;
    $("#firstClientIp").value = sg.next_free;
    if ((intVal("clientCount") || 1) > sg.free_after) $("#clientCount").value = Math.max(1, sg.free_after);
    $("#serverKeyMode").value = "existing";
    updateKeyModeUi();
    $("#serverPub").value = i["public-key"] || "";
    state.server.pub = i["public-key"] || ""; state.server.priv = "";
    // fresh client keys (never re-use keys that may already be peers somewhere) + numbering after the existing peers
    if (build(true)) {
      var base = val("namePrefix") || "client", start = (i.peers || []).length;
      state.clients.forEach(function (c, n) { c.name = base + "-" + (start + n + 1); });
      var s = readSettings();
      renderClients(s, false); renderDeploy(s);
    }
    persistWorking();
    toast(fmt(t("liveUsed"), { n: i.name, ip: sg.next_free }));
    var cc = $("#clientCount");
    cc.scrollIntoView({ behavior: "smooth", block: "center" });
    setTimeout(function () { cc.focus({ preventScroll: true }); cc.select(); }, 350);
  }

  function downloadAgentSpec() {
    var s = readSettings();
    var err = validate(s);
    if (err) { agentLog("✗ " + err, true); return; }
    if (!state.clients.length) build(false);
    var doc = { router: agentRouter(false), options: agentOptions(), spec: buildAgentSpec(readSettings()) };
    if (!doc.router.port) delete doc.router.port;
    downloadText("mikrotik-agent-spec.json", JSON.stringify(doc, null, 2));
  }

  // show only the credential fields that matter for the active tab / transport
  function updateCredsUi() {
    var active = document.querySelector(".tab.active");
    var tab = active ? active.dataset.tab : "script";
    $("#credsBlock").hidden = (tab === "script");
    var viaAgent = (tab === "agent" || tab === "live");
    $("#agentTransportField").hidden = !viaAgent;
    var ssh = (viaAgent && val("agentTransport") === "ssh");
    $("#routerSchemeField").hidden = ssh;
    $("#routerPort").placeholder = ssh ? "22" : "443 / 80";
  }

  // ---------- zip ----------
  function canvasToPng(canvas) {
    return new Promise(function (res) { canvas.toBlob(res, "image/png"); });
  }
  async function downloadAll() {
    if (!state.clients.length) return;
    var s = readSettings();
    var zip = new JSZip();
    var folder = zip.folder("clients");
    var used = {};
    for (var i = 0; i < state.clients.length; i++) {
      var c = state.clients[i];
      var conf = buildClientConf(c, s);
      var fn = sanitizeFilename(c.name);
      if (used[fn]) fn = fn + "-" + (i + 1); // avoid collisions on duplicate names
      used[fn] = true;
      folder.file(fn + ".conf", conf);
      // QR image (same content as the .conf)
      var cv = document.createElement("canvas");
      drawQr(cv, conf);
      var png = await canvasToPng(cv);
      if (png) folder.file(fn + ".png", png);
    }
    zip.file("mikrotik-setup.rsc", buildServerScript(s));
    zip.file("auto-add-mikrotik.ps1", buildPowerShell(s));
    zip.file("auto-add-mikrotik.sh", buildCurl(s));
    var out = await zip.generateAsync({ type: "blob" });
    downloadBlob("wireguard-configs.zip", out);
  }

  // ---------- copy ----------
  function copyText(text, btn) {
    function done() {
      if (!btn) { toast(t("toastCopied")); return; }
      var old = btn.textContent;
      btn.textContent = t("copied"); btn.classList.add("copied");
      toast(t("toastCopied"));
      setTimeout(function () { btn.textContent = old; btn.classList.remove("copied"); }, 1200);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
    } else { fallbackCopy(text); done(); }
  }
  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); } catch (e) {}
    ta.remove();
  }

  // ---------- events ----------
  function bind() {
    $("#generateBtn").addEventListener("click", function () { build(true); });
    $("#regenServerBtn").addEventListener("click", function () {
      var sel = $("#serverKeyMode");
      if (sel.value === "existing") { sel.value = "generate"; toggleKeyMode(); }
      var kp = wireguard.generateKeypair();
      state.server.priv = kp.privateKey; state.server.pub = kp.publicKey;
      $("#serverPriv").value = kp.privateKey; $("#serverPub").value = kp.publicKey;
      rebuild();
    });
    $("#downloadAllBtn").addEventListener("click", downloadAll);
    $("#pushBtn").addEventListener("click", pushToRouter);
    $("#agentTestBtn").addEventListener("click", agentTest);
    $("#agentPlanBtn").addEventListener("click", agentPlan);
    $("#agentApplyBtn").addEventListener("click", agentApply);
    $("#agentSpecBtn").addEventListener("click", downloadAgentSpec);
    $("#liveRefreshBtn").addEventListener("click", function () { liveRefresh(false); });
    $("#liveAuto").addEventListener("change", liveAutoSync);
    $("#liveFilter").addEventListener("input", function () { renderLive(false); });
    $("#liveOut").addEventListener("click", function (e) {
      var b = e.target.closest("button[data-live]");
      if (!b) return;
      if (b.dataset.live === "copy") copyText(b.dataset.text, b);
      else if (b.dataset.live === "use") liveUseServer(parseInt(b.dataset.idx, 10));
      else if (b.dataset.live === "endpoint") {
        $("#endpointHost").value = b.dataset.ep; rebuild(); persistWorking();
        toast(fmt(t("liveEndpointSet"), { e: b.dataset.ep }));
      }
    });
    $("#secretsToggle").addEventListener("click", function () { applySecrets(!document.body.classList.contains("hide-secrets")); });
    // enlarge a client's QR
    $("#clients").addEventListener("click", function (e) {
      var box = e.target.closest(".qr-box");
      if (!box) return;
      var c = state.clients[parseInt(box.closest(".client").dataset.idx, 10)];
      if (!c) return;
      $("#qrModalTitle").textContent = c.name + " · " + c.ip;
      drawQr($("#qrModalCanvas"), buildClientConf(c, readSettings()));
      $("#qrModal").hidden = false;
      $("#qrModalClose").focus();
    });
    function closeModal() { $("#qrModal").hidden = true; }
    $("#qrModalClose").addEventListener("click", closeModal);
    $("#qrModal").addEventListener("click", function (e) { if (e.target === this) closeModal(); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !$("#qrModal").hidden) closeModal(); });
    $("#agentTransport").addEventListener("change", function () { updateCredsUi(); agentInvalidate(); persistWorking(); });
    ["agentFingerprint", "optBackup", "optRollback", "optPlaceBefore"].forEach(function (id) {
      var el = $("#" + id);
      el.addEventListener(el.type === "checkbox" ? "change" : "input", function () { agentInvalidate(); persistWorking(); });
    });

    // tabs
    document.querySelectorAll(".tab").forEach(function (tab) {
      tab.addEventListener("click", function () {
        document.querySelectorAll(".tab").forEach(function (x) { x.classList.remove("active"); });
        tab.classList.add("active");
        var name = tab.dataset.tab;
        document.querySelectorAll(".tabpanel").forEach(function (p) {
          p.hidden = (p.dataset.panel !== name);
        });
        updateCredsUi();
      });
    });

    // copy buttons (deploy tab)
    document.querySelectorAll(".copy-btn").forEach(function (b) {
      b.addEventListener("click", function () {
        var target = $(b.dataset.copy);
        if (target) copyText(target.textContent, b);
      });
    });

    // live rebuild on settings change (keys preserved)
    var liveIds = ["endpointHost", "listenPort", "ifaceName", "wgCidr", "serverIp",
      "firstClientIp", "clientCount", "namePrefix", "tunnelMode", "extraAllowed",
      "wanIface", "dns", "mtu", "keepalive", "usePsk"];
    var deb;
    liveIds.forEach(function (id) {
      var el = $("#" + id);
      var ev = (el.type === "checkbox" || el.tagName === "SELECT") ? "change" : "input";
      el.addEventListener(ev, function () {
        clearTimeout(deb);
        deb = setTimeout(rebuild, 250);
      });
    });

    // creds change -> rebuild curl only (cheap) + remember (password excluded)
    ["routerScheme", "routerHost", "routerPort", "routerUser", "routerPass"].forEach(function (id) {
      var el = $("#" + id);
      var ev = (el.tagName === "SELECT") ? "change" : "input";
      el.addEventListener(ev, function () {
        if (state.clients.length) setCode($("#curlScript"), "sh", buildCurl(readSettings()));
        agentInvalidate();
        persistWorking();
      });
    });

    // profiles
    $("#saveProfileBtn").addEventListener("click", saveProfile);
    $("#deleteProfileBtn").addEventListener("click", deleteProfile);
    $("#profileSelect").addEventListener("change", function () {
      if (this.value) loadProfileByName(this.value);
      $("#deleteProfileBtn").disabled = !this.value;
    });

    // backup / restore / reset
    $("#backupBtn").addEventListener("click", exportBackup);
    $("#restoreBtn").addEventListener("click", function () { $("#restoreFile").click(); });
    $("#restoreFile").addEventListener("change", function () {
      if (this.files && this.files[0]) importBackup(this.files[0]);
      this.value = "";
    });
    $("#resetBtn").addEventListener("click", resetAll);

    // bulk rename clients
    $("#bulkRenameBtn").addEventListener("click", bulkRename);

    // download deploy scripts as files
    $("#downloadPs1Btn").addEventListener("click", function () {
      var s = readSettings(); if (validate(s)) return;
      downloadText("auto-add-mikrotik.ps1", buildPowerShell(s));
    });
    $("#downloadShBtn").addEventListener("click", function () {
      var s = readSettings(); if (validate(s)) return;
      downloadText("auto-add-mikrotik.sh", buildCurl(s));
    });

    // tunnel mode toggles extra-allowed visibility
    $("#tunnelMode").addEventListener("change", updateTunnelUi);

    // server key mode
    $("#serverKeyMode").addEventListener("change", toggleKeyMode);
    $("#serverPriv").addEventListener("input", function () {
      if (val("serverKeyMode") !== "generate") return;
      var pub = wireguard.publicFromPrivate(val("serverPriv"));
      if (pub) { state.server.priv = val("serverPriv"); state.server.pub = pub; $("#serverPub").value = pub; rebuild(); }
    });
    $("#serverPub").addEventListener("input", function () {
      if (val("serverKeyMode") !== "existing") return;
      state.server.pub = val("serverPub"); rebuild();
    });

    // delegated client card events
    var grid = $("#clients");
    grid.addEventListener("input", function (e) {
      if (!e.target.classList.contains("client-name")) return;
      var card = e.target.closest(".client");
      var idx = parseInt(card.dataset.idx, 10);
      state.clients[idx].name = e.target.value;
      var s = readSettings();
      var conf = buildClientConf(state.clients[idx], s);
      setCode(card.querySelector(".client-conf"), "conf", conf);
      drawQr(card.querySelector("canvas"), conf);
      renderDeploy(s); // names appear in comments / curl
    });
    grid.addEventListener("click", function (e) {
      var btn = e.target.closest("button[data-act]");
      if (!btn) return;
      var card = btn.closest(".client");
      var idx = parseInt(card.dataset.idx, 10);
      var c = state.clients[idx];
      var s = readSettings();
      var conf = buildClientConf(c, s);
      var act = btn.dataset.act;
      if (act === "conf") downloadText(sanitizeFilename(c.name) + ".conf", conf);
      else if (act === "qr") {
        card.querySelector("canvas").toBlob(function (blob) {
          downloadBlob(sanitizeFilename(c.name) + ".png", blob);
        });
      } else if (act === "copy") copyText(conf, btn);
      else if (act === "regen") {
        var kp = wireguard.generateKeypair();
        c.priv = kp.privateKey; c.pub = kp.publicKey; c.psk = kp.preSharedKey;
        var nc = buildClientConf(c, s);
        setCode(card.querySelector(".client-conf"), "conf", nc);
        drawQr(card.querySelector("canvas"), nc);
        renderDeploy(s);
      }
    });

    // language toggle
    $("#langToggle").addEventListener("click", function () {
      window.I18N.apply(window.I18N.lang === "fa" ? "en" : "fa");
    });
  }

  function updateTunnelUi() {
    $("#extraAllowedField").style.display = (val("tunnelMode") === "full") ? "none" : "";
    $("#wanIfaceField").style.display = (val("tunnelMode") === "full") ? "" : "none";
  }
  // visibility only — never touches the keys (used when loading a profile)
  function updateKeyModeUi() {
    var existing = val("serverKeyMode") === "existing";
    $("#serverPrivField").style.display = existing ? "none" : "";
    if (existing) {
      $("#serverPub").removeAttribute("readonly");
      $("#serverPub").placeholder = "paste server public key";
    } else {
      $("#serverPub").setAttribute("readonly", "readonly");
    }
  }
  function toggleKeyMode() {
    var existing = val("serverKeyMode") === "existing";
    updateKeyModeUi();
    if (existing) {
      $("#serverPub").value = ""; state.server.pub = "";
    } else {
      ensureServerKeys(false);
    }
    rebuild();
  }

  // ---------- profiles / persistence ----------
  // fields that make up a saved profile (password is intentionally NOT stored)
  var SAVE_FIELDS = ["endpointHost", "listenPort", "ifaceName", "wgCidr", "serverIp",
    "firstClientIp", "clientCount", "namePrefix", "tunnelMode", "extraAllowed",
    "dns", "mtu", "keepalive", "serverKeyMode", "serverPriv", "serverPub",
    "routerScheme", "routerHost", "routerPort", "routerUser",
    "wanIface", "agentTransport", "agentFingerprint"];
  var LS_LAST = "wg_last", LS_PROFILES = "wg_profiles", LS_ACTIVE = "wg_active";

  function collectValues() {
    var d = {};
    SAVE_FIELDS.forEach(function (id) { var el = $("#" + id); if (el) d[id] = el.value; });
    d.usePsk = $("#usePsk").checked;
    d.agentOpts = agentOptions();
    return d;
  }
  function applyValues(d) {
    if (!d) return;
    SAVE_FIELDS.forEach(function (id) {
      if (d[id] !== undefined) { var el = $("#" + id); if (el) el.value = d[id]; }
    });
    if (d.usePsk !== undefined) $("#usePsk").checked = !!d.usePsk;
    if (d.agentOpts) {
      $("#optBackup").checked = d.agentOpts.backup !== false;
      $("#optRollback").checked = d.agentOpts.rollback_on_error !== false;
      $("#optPlaceBefore").checked = d.agentOpts.place_before_drop !== false;
    }
    // sync server-key state from the restored inputs (no regeneration)
    state.server.priv = $("#serverPriv").value;
    state.server.pub = $("#serverPub").value;
    updateKeyModeUi();
    updateTunnelUi();
    updateCredsUi();
  }
  function lsGet(k, fallback) { try { return localStorage.getItem(k); } catch (e) { return fallback; } }
  function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  function lsDel(k) { try { localStorage.removeItem(k); } catch (e) {} }

  function persistWorking() { lsSet(LS_LAST, JSON.stringify(collectValues())); }
  function restoreWorking() {
    var raw = lsGet(LS_LAST);
    if (!raw) return false;
    try { applyValues(JSON.parse(raw)); return true; } catch (e) { return false; }
  }
  function getProfiles() { try { return JSON.parse(lsGet(LS_PROFILES) || "{}"); } catch (e) { return {}; } }
  function setProfiles(obj) { lsSet(LS_PROFILES, JSON.stringify(obj)); }

  function refreshProfiles() {
    var sel = $("#profileSelect");
    var active = lsGet(LS_ACTIVE) || "";
    var names = Object.keys(getProfiles()).sort();
    sel.innerHTML = "";
    var ph = document.createElement("option");
    ph.value = ""; ph.setAttribute("data-i18n", "profileLoadPlaceholder");
    ph.textContent = t("profileLoadPlaceholder");
    sel.appendChild(ph);
    names.forEach(function (n) {
      var o = document.createElement("option");
      o.value = n; o.textContent = n;
      sel.appendChild(o);
    });
    sel.value = (active && names.indexOf(active) !== -1) ? active : "";
    $("#deleteProfileBtn").disabled = !sel.value;
  }
  function saveProfile() {
    var current = lsGet(LS_ACTIVE) || "";
    var name = window.prompt(t("profileNamePrompt"), current);
    if (name === null) return;
    name = name.trim();
    if (!name) return;
    var profiles = getProfiles();
    profiles[name] = collectValues();
    setProfiles(profiles);
    lsSet(LS_ACTIVE, name);
    refreshProfiles();
    $("#profileSelect").value = name;
    $("#deleteProfileBtn").disabled = false;
    syncBulkName(true); // peer comments follow the profile name
  }
  function loadProfileByName(name) {
    var profiles = getProfiles();
    if (!profiles[name]) return;
    applyValues(profiles[name]);
    lsSet(LS_ACTIVE, name);
    build(false);              // rebuild text/QR/scripts using the restored keys
    syncBulkName(true);        // peer comments follow the profile name
  }
  function deleteProfile() {
    var sel = $("#profileSelect");
    var name = sel.value;
    if (!name) return;
    var profiles = getProfiles();
    delete profiles[name];
    setProfiles(profiles);
    if ((lsGet(LS_ACTIVE) || "") === name) lsDel(LS_ACTIVE);
    refreshProfiles();
  }

  // ---------- backup / restore / reset ----------
  function exportBackup() {
    var data = {
      app: "wireguard-mikrotik-generator", version: 1,
      exportedAt: new Date().toISOString(),
      active: lsGet(LS_ACTIVE) || "",
      profiles: getProfiles(),
      last: collectValues()
    };
    downloadText("wg-mikrotik-backup.json", JSON.stringify(data, null, 2));
  }
  function importBackup(file) {
    var reader = new FileReader();
    reader.onload = function () {
      try {
        var data = JSON.parse(reader.result);
        if (data.profiles && typeof data.profiles === "object") {
          var profs = getProfiles();
          Object.keys(data.profiles).forEach(function (k) { profs[k] = data.profiles[k]; });
          setProfiles(profs);
        }
        if (data.active) lsSet(LS_ACTIVE, data.active);
        refreshProfiles();
        if (data.last) { applyValues(data.last); persistWorking(); build(false); }
        window.alert(t("backupImported"));
      } catch (e) { window.alert(t("backupBad")); }
    };
    reader.readAsText(file);
  }
  function resetAll() {
    if (!window.confirm(t("resetConfirm"))) return;
    lsDel(LS_LAST); lsDel(LS_PROFILES); lsDel(LS_ACTIVE);
    location.reload();
  }

  // ---------- Windows PowerShell auto-add script ----------
  function buildPowerShell(s) {
    var base = getRestBase();
    var user = val("routerUser") || "admin";
    var pass = (val("routerPass") || "PASSWORD").replace(/`/g, "``").replace(/"/g, '`"');
    var steps = buildRestSteps(s);
    var L = [];
    L.push("# WireGuard -> MikroTik auto-add (RouterOS v7 REST API)");
    L.push("# 1) On the router enable REST:  /ip service set www-ssl disabled=no");
    L.push("# 2) Run this file:  powershell -ExecutionPolicy Bypass -File .\\auto-add-mikrotik.ps1");
    L.push("");
    L.push('$Router = "' + base + '"');
    L.push('$User   = "' + user + '"');
    L.push('$Pass   = "' + pass + '"   # set the router password here');
    L.push("");
    L.push("# trust the router's self-signed certificate (Windows PowerShell 5.1)");
    L.push("if ($PSVersionTable.PSVersion.Major -lt 6) {");
    L.push("  add-type @\"");
    L.push("using System.Net; using System.Security.Cryptography.X509Certificates;");
    L.push("public class TrustAllCerts : ICertificatePolicy {");
    L.push("  public bool CheckValidationResult(ServicePoint sp, X509Certificate c, WebRequest r, int p) { return true; } }");
    L.push("\"@");
    L.push("  [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCerts");
    L.push("  [System.Net.ServicePointManager]::SecurityProtocol = 'Tls12'");
    L.push("}");
    L.push("$extra = @{}; if ($PSVersionTable.PSVersion.Major -ge 6) { $extra['SkipCertificateCheck'] = $true }");
    L.push("");
    L.push('$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("$User`:$Pass"))');
    L.push('$headers = @{ Authorization = "Basic $auth" }');
    L.push("");
    L.push("function Send($method, $path, $json) {");
    L.push("  try {");
    L.push("    Invoke-RestMethod -Method $method -Uri \"$Router$path\" -Headers $headers -ContentType 'application/json' -Body $json @extra | Out-Null");
    L.push("    Write-Host \"  OK  $path\" -ForegroundColor Green");
    L.push("  } catch { Write-Host \"  ERR $path  ->  $($_.Exception.Message)\" -ForegroundColor Red }");
    L.push("}");
    L.push("");
    L.push('Write-Host "Adding WireGuard config to $Router ..." -ForegroundColor Cyan');
    steps.forEach(function (st) {
      L.push("Send '" + (st.method || "PUT") + "' '" + st.path + "' '" + JSON.stringify(st.body) + "'");
    });
    L.push('Write-Host "Done." -ForegroundColor Cyan');
    return L.join("\r\n");
  }

  function applySecrets(on) {
    document.body.classList.toggle("hide-secrets", on);
    var b = $("#secretsToggle");
    b.textContent = t(on ? "btnShowKeys" : "btnHideKeys");
    b.setAttribute("aria-pressed", on ? "true" : "false");
    lsSet("wg_hide_keys", on ? "1" : "");
  }

  // re-render labels when language flips (cards/deploy use translated strings)
  function refreshPushPlaceholder() {
    var log = $("#pushLog");
    if (log) log.setAttribute("data-ph", t("pushPlaceholder"));
    var alog = $("#agentLog");
    if (alog) alog.setAttribute("data-ph", t("agentPlaceholder"));
  }

  window.App = {
    onLangChange: function () {
      refreshPushPlaceholder();
      if ($("#agentStatus")) renderAgentStatus();
      if (agent.plan && !$("#agentPlan").hidden) renderPlan(agent.plan);
      if (live.data || live.error) renderLive(false);
      applySecrets(document.body.classList.contains("hide-secrets"));
      $("#qrModal").hidden = true;
      if (state.clients.length) {
        var s = readSettings();
        renderClients(s, false);
        renderDeploy(s);
      }
    }
  };

  // ---------- init ----------
  document.addEventListener("DOMContentLoaded", function () {
    window.I18N.init();
    refreshPushPlaceholder();
    applySecrets(lsGet("wg_hide_keys") === "1");
    $("#serverPub").setAttribute("readonly", "readonly");
    bind();
    refreshProfiles();

    if (restoreWorking()) {
      // returning visitor — keep their last values + server keys
      build(false);
    } else {
      // first visit — sensible defaults + a fresh server keypair
      ensureServerKeys(true);
      updateTunnelUi();
      build(true);
    }
    syncBulkName();
    updateTunnelUi();
    updateCredsUi();
    detectAgent();
  });
})();
