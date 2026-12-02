// npm install axios got node-fetch superagent got-scraping undici && node run.mjs
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
for (const k of Object.keys(process.env)) if (k.toLowerCase().includes("proxy")) delete process.env[k];
import https from "node:https";
import http2 from "node:http2";
import axios from "axios";
import got from "got";
import nodeFetch from "node-fetch";
import superagent from "superagent";
import { gotScraping } from "got-scraping";
import { request as undiciRequest } from "undici";

const U = (l) => `https://capture.test:8443/r?label=${l}`;
const agent = new https.Agent({ rejectUnauthorized: false });
const scraping = (b) => () => gotScraping({ url: U(`imp-got-scraping-${b}`), https: { rejectUnauthorized: false },
  headerGeneratorOptions: { browsers: [b], operatingSystems: ["windows"], devices: ["desktop"] } });
const jobs = {
  "lib-node-fetch": () => fetch(U("lib-node-fetch")).then((r) => r.text()),
  "lib-node-undici": () => undiciRequest(U("lib-node-undici")).then((r) => r.body.text()),
  "lib-node-https": () => new Promise((ok, no) => https.get(U("lib-node-https"), { agent }, (r) => { r.resume(); r.on("end", ok); }).on("error", no)),
  "lib-node-http2": () => new Promise((ok, no) => {
    const s = http2.connect("https://capture.test:8443", { rejectUnauthorized: false });
    s.on("error", no);
    const r = s.request({ ":path": "/r?label=lib-node-http2" });
    r.on("data", () => {}); r.on("end", () => { s.close(); ok(); }); r.end();
  }),
  "lib-node-axios": () => axios.get(U("lib-node-axios"), { httpsAgent: agent, proxy: false }),
  "lib-node-got": () => got(U("lib-node-got"), { https: { rejectUnauthorized: false } }),
  "lib-node-got-h2": () => got(U("lib-node-got-h2"), { http2: true, https: { rejectUnauthorized: false } }),
  "lib-node-node-fetch": () => nodeFetch(U("lib-node-node-fetch"), { agent }).then((r) => r.text()),
  "lib-node-superagent": () => superagent.get(U("lib-node-superagent")).disableTLSCerts(),
  "imp-got-scraping-chrome": scraping("chrome"),
  "imp-got-scraping-firefox": scraping("firefox"),
};
for (const [label, fn] of Object.entries(jobs)) {
  try { await fn(); console.log(label, "OK"); } catch (e) { console.log(label, "FAIL", String(e).slice(0, 120)); }
}
process.exit(0);
