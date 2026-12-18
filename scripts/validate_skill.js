#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
  "id": "020",
  "slug": "web-security-csp-xss-hardening",
  "title": "Content Security Policy, Trusted Types, and DOM XSS Prevention",
  "description": "Hardens web applications against Cross-Site Scripting (XSS) and supply-chain injection using strict nonce-based Content Security Policy (CSP), Trusted Types, DOMPurify sanitization, and safe URL validation.",
  "category": "Frontend & Web Engineering",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "App Framework & Hosting",
      "detail": "SSR/Edge server (Next.js middleware, Nginx, Cloudflare, Express) capable of generating per-request nonces and headers."
    },
    {
      "field": "Third-Party Scripts & Origins",
      "detail": "Legitimate analytics, payment (Stripe), font, image, and API origins required by the app."
    },
    {
      "field": "HTML / Rich-Text Surfaces",
      "detail": "Places where Markdown, CMS HTML, SVG uploads, or `postMessage` payloads are rendered or processed."
    },
    {
      "field": "Reporting Endpoint",
      "detail": "Destination URL (`report-to` / `report-uri`) for CSP violation telemetry."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Audit DOM Sinks and Unsafe URLs",
      "actions": [
        "Search the codebase for `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `new Function`, and `v-html`.",
        "Audit dynamic `<a href={userUrl}>`, `<iframe src>`, and `window.open` calls for `javascript:` or `data:text/html` injection."
      ]
    },
    {
      "stepTitle": "Sanitize HTML and Lock Down SVG/URLs",
      "actions": [
        "Wrap unavoidable HTML rendering with `DOMPurify.sanitize(html, { USE_PROFILES: { html: true } })` and forbid `<script>`, `<iframe>`, and `on*` attributes.",
        "Add a `safeHref(url)` helper using `new URL(url, origin)` that permits only `http:`, `https:`, and `mailto:` protocols."
      ]
    },
    {
      "stepTitle": "Design Nonce-Based Strict CSP Header",
      "actions": [
        "Generate a 128-bit+ cryptographic random nonce per SSR request and attach it to `<script nonce={nonce}>` and the CSP header.",
        "Configure `default-src 'self'; script-src 'nonce-...' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';` plus explicit `connect-src`/`img-src`."
      ]
    },
    {
      "stepTitle": "Enable Trusted Types and PostMessage Origin Checks",
      "actions": [
        "Enforce `require-trusted-types-for 'script'` with a single audited `DOMPurify` Trusted Types policy where browser support/requirements allow.",
        "Verify every `window.addEventListener('message', ...)` handler checks `event.origin` strictly against an exact origin allowlist."
      ]
    },
    {
      "stepTitle": "Deploy Report-Only and Validate Enforcement",
      "actions": [
        "Ship `Content-Security-Policy-Report-Only` first, monitor violation reports in staging/production, then switch to enforcing `Content-Security-Policy`.",
        "Verify with CSP Evaluator / DevTools that no `'unsafe-inline'` script fallback or missing `object-src 'none'` gaps remain."
      ]
    }
  ],
  "rules": [
    "Strict CSP Baseline: `object-src 'none'; base-uri 'none'; frame-ancestors 'none';` must always be present to block plugin, base-tag, and clickjacking attacks.",
    "Protocol Allowlist Rule: `const ALLOWED_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);` - reject all other URL schemes before rendering `href`.",
    "PostMessage Rule: never check `event.origin.includes('example.com')`; use exact equality `if (event.origin !== EXPECTED_ORIGIN) return;`."
  ],
  "pitfalls": [
    "Allowlisting entire CDN domains like `https://cdn.jsdelivr.net` or `*.googleapis.com` in `script-src`, which attackers can bypass by hosting malicious JSONP/Angular payloads on the same CDN.",
    "Sanitizing HTML on the server days earlier and trusting it raw on the client without sanitizing at the render boundary.",
    "Serving user-uploaded `.svg` files inline on the same origin, allowing embedded `<script>` tags in SVG to execute under the app's origin."
  ],
  "checklist": [
    "Audit report and remediation of all unsafe DOM sinks and URL bindings.",
    "Reusable `safeHref` validator and DOMPurify sanitization wrapper.",
    "Per-request nonce CSP middleware/header configuration with `Report-Only` rollout plan.",
    "Verified `postMessage` origin checks and zero CSP console violations on key flows."
  ]
};

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
