(function () {
  "use strict";
  var token = document.querySelector('meta[name="ab-token"]').content;
  var diff = parseInt(document.querySelector('meta[name="ab-diff"]').content, 10) || 0;
  var msg = document.getElementById("msg");

  function fail(t, ref) {
    document.getElementById("box").className = "box err";
    msg.textContent = t + (ref ? "\nReference: " + ref : "");
  }

  // Software rasterisers (SwiftShader, llvmpipe) draw this scene identically everywhere,
  // so their hashes form a small known set whatever the renderer string claims.
  function renderHash(gl) {
    try {
      var vs = gl.createShader(gl.VERTEX_SHADER);
      gl.shaderSource(vs, "attribute vec2 p;attribute vec3 c;varying vec3 v;void main(){v=c;gl_Position=vec4(p,0.0,1.0);}");
      gl.compileShader(vs);
      var fs = gl.createShader(gl.FRAGMENT_SHADER);
      gl.shaderSource(fs, "precision highp float;varying vec3 v;void main(){float t=sin(v.x*37.0)*cos(v.y*23.0)+fract(v.z*13.37);gl_FragColor=vec4(fract(v*t*7.13),0.5+0.5*sin(t*3.0));}");
      gl.compileShader(fs);
      var pr = gl.createProgram();
      gl.attachShader(pr, vs); gl.attachShader(pr, fs); gl.linkProgram(pr); gl.useProgram(pr);
      var d = new Float32Array([
        -0.9, -0.8, 1, 0, 0.2,   0.8, -0.9, 0, 1, 0.4,   0.1, 0.95, 0.3, 0.2, 1,
        -0.95, 0.6, 0.9, 0.9, 0.1,   0.7, 0.7, 0.1, 0.8, 0.9,   -0.2, -0.95, 0.6, 0.1, 0.7,
        -0.5, 0.0, 0.2, 0.5, 0.9,   0.95, 0.1, 0.8, 0.3, 0.3,   0.0, 0.5, 0.4, 0.9, 0.5]);
      var b = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.bufferData(gl.ARRAY_BUFFER, d, gl.STATIC_DRAW);
      var lp = gl.getAttribLocation(pr, "p"), lc = gl.getAttribLocation(pr, "c");
      gl.enableVertexAttribArray(lp); gl.vertexAttribPointer(lp, 2, gl.FLOAT, false, 20, 0);
      gl.enableVertexAttribArray(lc); gl.vertexAttribPointer(lc, 3, gl.FLOAT, false, 20, 8);
      gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
      gl.clearColor(0.1, 0.2, 0.3, 1); gl.clear(gl.COLOR_BUFFER_BIT);
      gl.drawArrays(gl.TRIANGLES, 0, 9);
      var w = gl.drawingBufferWidth, h = gl.drawingBufferHeight, px = new Uint8Array(w * h * 4);
      gl.readPixels(0, 0, w, h, gl.RGBA, gl.UNSIGNED_BYTE, px);
      var x = 0x811c9dc5;
      for (var i = 0; i < px.length; i++) { x ^= px[i]; x = Math.imul(x, 0x01000193); }
      return (x >>> 0).toString(16);
    } catch (e) { return ""; }
  }

  function workerMain() {
    var K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
    var W = new Uint32Array(64);
    function rr(x, n) { return (x >>> n) | (x << (32 - n)); }
    // Returns the first two words of sha256(ascii string).
    function sha(str) {
      var l = str.length, nb = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(nb), i;
      for (i = 0; i < l; i++) m[i] = str.charCodeAt(i);
      m[l] = 0x80;
      var bits = l * 8;
      m[nb - 4] = bits >>> 24; m[nb - 3] = bits >>> 16; m[nb - 2] = bits >>> 8; m[nb - 1] = bits;
      var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
      for (var o = 0; o < nb; o += 64) {
        for (i = 0; i < 16; i++) W[i] = (m[o+4*i] << 24) | (m[o+4*i+1] << 16) | (m[o+4*i+2] << 8) | m[o+4*i+3];
        for (i = 16; i < 64; i++) {
          var a15 = W[i-15], a2 = W[i-2];
          W[i] = (W[i-16] + (rr(a15,7) ^ rr(a15,18) ^ (a15 >>> 3)) + W[i-7] + (rr(a2,17) ^ rr(a2,19) ^ (a2 >>> 10))) | 0;
        }
        var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
        for (i = 0; i < 64; i++) {
          var t1 = (h + (rr(e,6) ^ rr(e,11) ^ rr(e,25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
          var t2 = ((rr(a,2) ^ rr(a,13) ^ rr(a,22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
          h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        h0=(h0+a)|0; h1=(h1+b)|0; h2=(h2+c)|0; h3=(h3+d)|0; h4=(h4+e)|0; h5=(h5+f)|0; h6=(h6+g)|0; h7=(h7+h)|0;
      }
      return [h0 >>> 0, h1 >>> 0];
    }
    function lz(w) { return w[0] === 0 ? 32 + Math.clz32(w[1]) : Math.clz32(w[0]); }
    onmessage = function (ev) {
      var nonce = ev.data.nonce, d = ev.data.diff, c = 0, t0 = Date.now();
      while (lz(sha(nonce + ":" + c)) < d) c++;
      postMessage({
        counter: String(c), ms: Date.now() - t0,
        w: { ua: navigator.userAgent, langs: Array.prototype.slice.call(navigator.languages || []),
             hwc: navigator.hardwareConcurrency || 0, wd: !!navigator.webdriver,
             pl: navigator.platform || "", dm: navigator.deviceMemory || 0,
             tz: (function () { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) { return ""; } })(),
             glh: (function () {
               try { var g = new OffscreenCanvas(64, 64).getContext("webgl", { antialias: true }); return g ? renderHash(g) : ""; } catch (e) { return ""; }
             })(),
             gl: (function () {
               try {
                 var g = new OffscreenCanvas(1, 1).getContext("webgl");
                 var x = g && g.getExtension("WEBGL_debug_renderer_info");
                 return x ? String(g.getParameter(x.UNMASKED_RENDERER_WEBGL) || "") : "";
               } catch (e) { return ""; }
             })() }
      });
    };
  }

  function nonceOf(tok) {
    try {
      var p = tok.slice(0, tok.lastIndexOf(".")).replace(/-/g, "+").replace(/_/g, "/");
      while (p.length % 4) p += "=";
      return JSON.parse(atob(p)).n;
    } catch (e) { return ""; }
  }

  var glExt = false;
  function glRenderer() {
    try {
      var c = document.createElement("canvas");
      var gl = c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!gl) return "";
      var ext = gl.getExtension("WEBGL_debug_renderer_info");
      glExt = !!ext;
      return String(gl.getParameter(ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER) || "");
    } catch (e) { return ""; }
  }

  // Automation leaves its own code in error stacks/filenames; real input
  // produces trusted events.
  var autoErr = false, sawInput = false;
  window.addEventListener("error", function (ev) {
    if (/^(eval code|debugger eval code)$|chrome:\/\/juggler|__playwright_evaluation_script__|pptr:/.test(String(ev.filename || ""))) autoErr = true;
  }, true);
  ["pointerdown", "keydown", "touchstart"].forEach(function (t) {
    window.addEventListener(t, function (ev) { if (ev.isTrusted) sawInput = true; }, true);
  });

  function fontBits() {
    try {
      var c = document.createElement("canvas").getContext("2d"), t = "mmmmmmmmmmlli1WQ@#";
      var w = function (f) { c.font = "32px " + f; return c.measureText(t).width; };
      var bm = w("monospace"), bs = w("serif");
      var has = function (n) { var q = "'" + n + "'"; return w(q + ",monospace") !== bm || w(q + ",serif") !== bs; };
      return { segoe: has("Segoe UI"), consolas: has("Consolas"), dejavu: has("DejaVu Sans"),
               liberation: has("Liberation Sans"), hneue: has("Helvetica Neue"), menlo: has("Menlo") };
    } catch (e) { return null; }
  }

  function textDelta() {
    try {
      var c = document.createElement("canvas").getContext("2d");
      c.font = "20px monospace";
      return 10 * c.measureText("m").width - c.measureText("mmmmmmmmmm").width;
    } catch (e) { return 0; }
  }

  // x86 FPUs return a negative default NaN for 0/0, ARM a positive one, so
  // an iOS or Android UA on an x86 CPU is an emulator or a desktop.
  // @see https://github.com/crowdsecurity/sec-lists/blob/master/web/custom-bot-detections/cpu-arch-v1.js
  function cpuArch() {
    try {
      var b = atob("AGFzbQEAAAABBAFgAAADAgEABQMBAAEHDQIDbWVtAgADcnVuAAAKFAESAEEAQwAAAABDAAAAAJU4AgAL");
      var u = new Uint8Array(b.length);
      for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
      var inst = new WebAssembly.Instance(new WebAssembly.Module(u), {});
      inst.exports.run();
      var hi = new Uint8Array(inst.exports.mem.buffer, 0, 4)[3];
      return hi === 0xff ? "x86" : hi === 0x7f ? "arm" : "";
    } catch (e) { return ""; }
  }

  function media(q) { try { return matchMedia(q).matches ? 1 : 0; } catch (e) { return 0; } }

  function scrollbarWidth() {
    try {
      var d = document.createElement("div");
      d.style.cssText = "position:absolute;top:-200px;width:100px;height:100px;overflow:scroll";
      document.body.appendChild(d);
      var w = d.offsetWidth - d.clientWidth;
      d.remove();
      return w;
    } catch (e) { return 0; }
  }

  // Getters and natives that stealth tools patch, checked with a fresh
  // iframe's Function.prototype.toString. Lie probes adapted from CreepJS
  // (https://github.com/abrahamjuliot/creepjs, MIT, (c) 2021 abrahamjuliot):
  //  name    - V8 prints a native as "function [get ]name() { [native code] }";
  //            a Proxy or bound wrapper prints without the name
  //  shape   - natives have exactly own keys length+name and no prototype
  //  illegal - a native getter called on the wrong object throws TypeError
  //  frames  - (V8) that TypeError's first frame is our caller, not a wrapper
  //  proxy   - a Proxy recurses forever through a self-referencing prototype
  function abWrong(o, k) { return o[k]; }
  function tampered() {
    var out = [], eng = engineName();
    try {
      var f = document.createElement("iframe");
      f.style.display = "none";
      document.body.appendChild(f);
      var ts = f.contentWindow.Function.prototype.toString;
      var lies = function (fn, proto, prop, isGet) {
        var r = [], s = "";
        try { s = ts.call(fn); } catch (e) { return ["tostring"]; }
        if (!/\{\s*\[native code\]\s*\}\s*$/.test(s)) r.push("src");
        else if (eng === "v8" && s !== "function " + (isGet ? "get " : "") + prop + "() { [native code] }") r.push("name");
        try { if ("prototype" in fn || Reflect.ownKeys(fn).length !== 2) r.push("shape"); } catch (e) {}
        if (isGet) {
          try { abWrong(proto, prop); r.push("illegal"); } catch (e) {
            if (!(e instanceof TypeError)) r.push("illegal");
            else if (eng === "v8" && !/^\s*at abWrong\b/.test(String(e.stack).split("\n")[1] || "")) r.push("frames");
          }
        }
        var pp = Object.getPrototypeOf(fn);
        try { Reflect.setPrototypeOf(fn, Object.create(fn)); ("_" + Math.random()) in fn; } catch (e) { r.push("proxy"); }
        finally { try { Object.setPrototypeOf(fn, pp); } catch (e) {} }
        return r;
      };
      var add = function (name, r) { for (var i = 0; i < r.length; i++) out.push(name + ":" + r[i]); };
      ["userAgent", "platform", "vendor", "languages", "hardwareConcurrency", "deviceMemory", "maxTouchPoints", "plugins", "webdriver", "userAgentData"].forEach(function (p) {
        if (Object.prototype.hasOwnProperty.call(navigator, p)) { out.push(p + ":own"); return; }
        var d = Object.getOwnPropertyDescriptor(Navigator.prototype, p);
        if (d && d.get) add(p, lies(d.get, Navigator.prototype, p, true));
      });
      [[window.HTMLCanvasElement && HTMLCanvasElement.prototype, "toDataURL"],
       [window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, "getImageData"],
       [Date.prototype, "getTimezoneOffset"],
       [window.WebGLRenderingContext && WebGLRenderingContext.prototype, "getParameter"],
       [window.Permissions && Permissions.prototype, "query"],
       [Function.prototype, "toString"]].forEach(function (x) {
        if (x[0] && typeof x[0][x[1]] === "function") add(x[1], lies(x[0][x[1]], x[0], x[1], false));
      });
      ["width", "height"].forEach(function (p) {
        var sd = Object.getOwnPropertyDescriptor(Screen.prototype, p);
        if (sd && sd.get) add("screen." + p, lies(sd.get, Screen.prototype, p, true));
      });
      // Deleting and redefining webdriver moves it to the end of the key list.
      var nk = Object.getOwnPropertyNames(Navigator.prototype);
      // WebKit defines webdriver in a separate IDL file, so only judge V8 and SpiderMonkey.
      if (eng !== "jsc" && nk.length > 5 && nk[nk.length - 1] === "webdriver") out.push("webdriver:order");
      f.remove();
    } catch (e) {}
    return out.slice(0, 20);
  }

  // Real browsers expose the same 5 PDF plugins as genuine Plugin objects;
  // stealth kits ship an outdated list ("Native Client") or plain objects.
  function pluginInfo() {
    try {
      var ps = navigator.plugins, names = [], real = typeof PluginArray === "function" && ps instanceof PluginArray;
      for (var i = 0; i < ps.length && i < 10; i++) {
        names.push(String(ps[i].name));
        if (typeof Plugin === "function" && !(ps[i] instanceof Plugin)) real = false;
      }
      return { real: real, names: names, mimes: navigator.mimeTypes ? navigator.mimeTypes.length : 0 };
    } catch (e) { return null; }
  }

  // Smallest step of performance.now(): browsers coarsen it (Chrome 0.1 ms,
  // Firefox/Safari 1 ms); JS engines and jsdom tick in nanoseconds.
  function timerStep() {
    try {
      var best = 1e9, last = performance.now();
      for (var i = 0; i < 20000 && best > 1e-6; i++) {
        var t = performance.now();
        if (t > last) { best = Math.min(best, t - last); last = t; }
      }
      return best === 1e9 ? 0 : best;
    } catch (e) { return 0; }
  }

  function webgpuFallback() {
    try {
      if (!navigator.gpu || !navigator.gpu.requestAdapter) return Promise.resolve(false);
      var t = new Promise(function (r) { setTimeout(function () { r(null); }, 600); });
      return Promise.race([navigator.gpu.requestAdapter(), t]).then(function (a) {
        return !!(a && (a.isFallbackAdapter || (a.info && a.info.isFallbackAdapter)));
      }, function () { return false; });
    } catch (e) { return Promise.resolve(false); }
  }

  // Chrome APIs that exist on one platform only (desktop vs Android).
  function platformAPIs() {
    return { desk: typeof window.EyeDropper === "function" || !!navigator.hid, andr: "contacts" in navigator && "ContactsManager" in window };
  }

  function permsGranted() {
    try {
      if (!navigator.permissions || !navigator.permissions.query) return Promise.resolve(0);
      return Promise.all(["geolocation", "camera", "microphone", "notifications"].map(function (n) {
        return navigator.permissions.query({ name: n }).then(function (p) { return p.state === "granted" ? 1 : 0; }, function () { return 0; });
      })).then(function (a) { return a.reduce(function (x, y) { return x + y; }, 0); }, function () { return 0; });
    } catch (e) { return Promise.resolve(0); }
  }

  // V8 runs Error.prepareStackTrace on a logged error only while a CDP client
  // (Puppeteer, Playwright, Selenium, open DevTools) has Runtime enabled. A
  // fresh iframe's Error and console avoid page wrappers such as Sentry.
  function cdp() {
    var hit = false;
    try {
      var f = document.createElement("iframe");
      f.style.display = "none";
      document.body.appendChild(f);
      var w = f.contentWindow, probe = new w.Error();
      w.Error.prepareStackTrace = function (e) { if (e === probe) hit = true; return ""; };
      w.console.debug(probe);
      // WebKit: the inspector reads a logged element's id while formatting it.
      var el = w.document.createElement("div");
      Object.defineProperty(el, "id", { get: function () { hit = true; return ""; } });
      w.console.debug(el);
      // Some CDP clients request deep object previews, which run getters.
      var o = {};
      Object.defineProperty(o, "id", { get: function () { hit = true; return "x"; } });
      w.console.log(o);
      f.remove();
    } catch (x) {}
    return hit;
  }

  function engineName() {
    try { (-1).toFixed(-1); } catch (e) {
      var m = String(e && e.message);
      if (/^toFixed\(\) digits argument/.test(m)) return "v8";
      if (/^precision -1 out of range/.test(m)) return "spidermonkey";
      if (/^toFixed\(\) argument must be/.test(m)) return "jsc";
    }
    return "";
  }

  function canvasNoise() {
    try {
      var read = function () {
        var c = document.createElement("canvas");
        c.width = 64; c.height = 32;
        var x = c.getContext("2d");
        x.fillStyle = "#f60"; x.fillRect(0, 0, 64, 32);
        x.fillStyle = "#069"; x.font = "14px Arial"; x.fillText("ab\u00e9\u263a", 2, 20);
        return c.toDataURL();
      };
      return read() !== read();
    } catch (e) { return false; }
  }

  function detachedWindow() {
    try {
      var d = document.createElement("iframe");
      d.srcdoc = "<!doctype html>";
      return d.contentWindow !== null; // browsers: null until attached
    } catch (e) { return false; }
  }

  function automationGlobals() {
    var re = /^(\$?cdc_|\$wdc_|__playwright|__pw_|__selenium|_selenium|__webdriver|__driver_|__fxdriver|\$chrome_asyncScriptInfo|__\$webdriverAsyncExecutor|callPhantom|_phantom|__phantomas|__nightmare|nightmare$|domAutomation|__puppeteer|__lightpanda|CefSharp|RunPerfTest|awesomium|fmget_targets|geb$|_Selenium_IDE_Recorder|calledSelenium|wdioElectron|webdriver$|__lastWatir|_WEBDRIVER_ELEM_CACHE|ChromeDriverw)/;
    var cdc = /^[a-z]{3}_\w+_(Array|Promise|Symbol)$/; // ChromeDriver: cdc_<random>_Array
    try {
      var ks = Object.getOwnPropertyNames(window).concat(Object.getOwnPropertyNames(document));
      for (var i = 0; i < ks.length; i++) if (re.test(ks[i])) return true;
      var wk = Object.getOwnPropertyNames(window);
      for (var j = 0; j < wk.length; j++) if (cdc.test(wk[j])) return true;
      var de = document.documentElement;
      if (de && (de.hasAttribute("selenium") || de.hasAttribute("webdriver") || de.hasAttribute("driver"))) return true;
    } catch (e) {}
    return false;
  }

  function webdriverTampered() {
    try {
      if (Object.getOwnPropertyDescriptor(navigator, "webdriver")) return true;
      var d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(navigator), "webdriver");
      // Every modern browser has the getter; "delete Navigator.prototype.webdriver" removes it.
      if (!d && window.CSS && CSS.supports && CSS.supports("border-end-end-radius: initial")) return true;
      if (d && d.get && !/\[native code\]/.test(Function.prototype.toString.call(d.get))) return true;
    } catch (e) {}
    return false;
  }

  function iframeView() {
    try {
      var f = document.createElement("iframe");
      f.style.display = "none";
      f.srcdoc = "<!doctype html><title></title>";
      document.body.appendChild(f);
      var n = f.contentWindow.navigator;
      var v = { ua: n.userAgent, wd: !!n.webdriver, plat: n.platform || "" };
      try { v.tz = f.contentWindow.Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}
      f.remove();
      return v;
    } catch (e) { return null; }
  }

  function signals() {
    var n = navigator, uad = n.userAgentData;
    var ifr = iframeView();
    var s = {
      ua: n.userAgent,
      uad: !!uad,
      brands: uad && uad.brands ? uad.brands.map(function (b) { return { brand: b.brand, version: b.version }; }) : [],
      mob: !!(uad && uad.mobile),
      plat: (uad && uad.platform) || n.platform || "",
      wd: !!n.webdriver,
      langs: Array.prototype.slice.call(n.languages || []),
      plugins: n.plugins ? n.plugins.length : 0,
      hwc: n.hardwareConcurrency || 0,
      tz: (function () { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) { return ""; } })(),
      outer: [window.outerWidth | 0, window.outerHeight | 0],
      scr: [screen.width | 0, screen.height | 0],
      glr: glRenderer(),
      glh: (function () {
        try {
          var c = document.createElement("canvas"); c.width = 64; c.height = 64;
          var g = c.getContext("webgl", { antialias: true, preserveDrawingBuffer: true });
          return g ? renderHash(g) : "";
        } catch (e) { return ""; }
      })(),
      chr: typeof window.chrome === "object" && window.chrome !== null,
      cdp: cdp(),
      evl: eval.toString().length,
      ntf: false,
      glb: automationGlobals(),
      wdt: webdriverTampered(),
      pl: n.platform || "",
      ifr: ifr,
      eng: engineName(),
      uadn: !!uad && typeof window.NavigatorUAData === "function" && uad instanceof window.NavigatorUAData,
      ftr: ["CompressionStream", "Navigation", "Highlight"].every(function (k) { return typeof window[k] === "function"; }),
      vis: document.visibilityState || "",
      cnv: canvasNoise(),
      det: detachedWindow(),
      dm: n.deviceMemory || 0,
      glx: glExt,
      mtp: n.maxTouchPoints || 0,
      sbw: scrollbarWidth(),
      arch: cpuArch(),
      hov: media("(any-hover: hover)") && media("(pointer: fine)"),
      fonts: fontBits(),
      tmd: textDelta(),
      bid: typeof n.buildID === "string" ? n.buildID : "",
      osc: typeof n.oscpu === "string" ? n.oscpu : "",
      h264: (function () { try { var v = document.createElement("video"); return v.canPlayType ? v.canPlayType('video/mp4; codecs="avc1.42E01E"') : ""; } catch (e) { return ""; } })(),
      tamp: tampered(),
      papi: platformAPIs(),
      plg: pluginInfo(),
      tick: timerStep(),
      loc: (function () { try { return Intl.DateTimeFormat().resolvedOptions().locale || ""; } catch (e) { return ""; } })(),
      proc: typeof window.process === "object" && window.process !== null && !!window.process.versions,
      brave: typeof navigator.brave === "object",
      tzo: (function () { var y = new Date().getFullYear(); return [new Date(y, 0, 1, 12).getTimezoneOffset(), new Date(y, 6, 1, 12).getTimezoneOffset()]; })(),
      wdtype: typeof n.webdriver
    };
    var extra = Promise.all([permsGranted().then(function (k) { s.perms = k; }),
                             webgpuFallback().then(function (fb) { s.gpufb = fb; })]);
    if (window.Notification && n.permissions && n.permissions.query) {
      return Promise.all([extra, n.permissions.query({ name: "notifications" }).then(function (p) {
        s.ntf = Notification.permission === "denied" && p.state === "prompt";
      }, function () {})]).then(function () { return s; });
    }
    return extra.then(function () { return s; });
  }

  function solve(nonce) {
    return new Promise(function (resolve, reject) {
      var w;
      try {
        var src = renderHash.toString() + ";(" + workerMain.toString() + ")()";
        w = new Worker(URL.createObjectURL(new Blob([src], { type: "text/javascript" })));
      } catch (e) { reject(e); return; }
      w.onmessage = function (ev) { w.terminate(); resolve(ev.data); };
      w.onerror = function (e) { w.terminate(); reject(e); };
      w.postMessage({ nonce: nonce, diff: diff });
    });
  }

  function offerContinue(tok2) {
    var box = document.getElementById("box");
    box.className = "box err";
    msg.textContent = "One more step: please confirm you're a person.";
    var b = document.createElement("button");
    b.type = "button";
    b.textContent = "Continue";
    b.style.cssText = "margin-top:12px;padding:8px 20px;font:inherit;border-radius:6px;border:1px solid var(--muted);background:var(--accent);color:#fff;cursor:pointer";
    box.appendChild(b);
    b.focus();
    b.addEventListener("click", function () {
      b.disabled = true;
      var d2 = 0;
      try { var p = tok2.slice(0, tok2.lastIndexOf(".")).replace(/-/g, "+").replace(/_/g, "/"); while (p.length % 4) p += "="; d2 = JSON.parse(atob(p)).d; } catch (e) {}
      diff = d2 || diff;
      Promise.all([signals(), solve(nonceOf(tok2))]).then(function (r) {
        var s = r[0], pow = r[1];
        s.w = pow.w; s.aerr = autoErr; s.inp = sawInput;
        s.act = !!(navigator.userActivation && navigator.userActivation.hasBeenActive);
        return fetch("/.antibot/verify", { method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json" }, body: JSON.stringify({ t: tok2, c: pow.counter, s: s, p: "" }) });
      }).then(function (resp) { return resp.json(); }).then(function (j) {
        if (j && j.ok) { location.replace(j.return || "/"); return; }
        fail("We couldn't verify your browser. If this keeps happening, try another browser or disable automation extensions.", j && j.ref);
      }).catch(function () { fail("Verification failed to run. Please reload the page."); });
    });
  }

  var nonce = nonceOf(token);
  if (!nonce) { fail("Something went wrong. Please reload."); return; }

  var probe = "";
  try { probe = typeof __abp === "function" ? String(__abp()) : ""; } catch (e) {}

  Promise.all([signals(), solve(nonce)]).then(function (r) {
    var s = r[0], pow = r[1];
    s.w = pow.w;
    s.aerr = autoErr;
    s.inp = sawInput;
    s.act = !!(navigator.userActivation && navigator.userActivation.hasBeenActive);
    return fetch("/.antibot/verify", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ t: token, c: pow.counter, s: s, p: probe })
    });
  }).then(function (resp) {
    return resp.json().then(function (j) { return { status: resp.status, j: j }; });
  }).then(function (r) {
    if (r.j && r.j.ok) { location.replace(r.j.return || "/"); return; }
    if (r.j && r.j.button) { offerContinue(r.j.button); return; }
    if (r.status === 403 && r.j && r.j.retry) { location.reload(); return; }
    fail("We couldn't verify your browser. If this keeps happening, try another browser or disable automation extensions.", r.j && r.j.ref);
  }).catch(function () {
    fail("Verification failed to run. Please reload the page.");
  });
})();
