---
name: web-security-csp-xss-hardening
description: >-
  Use when: Configuring or tightening `Content-Security-Policy` headers without breaking legitimate app scripts or analytics. Hardens web applications against Cross-Site Scripting (XSS) and supply-chain injection using strict nonce-based Content Security Policy (CSP), Trusted Types, DOMPurify sanitization, and safe URL validation. Produces: Audit report and remediation of all unsafe DOM sinks and URL bindings. | Kích hoạt khi cần: Gia cố Content Security Policy, Trusted Types và Phòng chống DOM XSS - Bảo vệ ứng dụng web trước tấn công XSS và chèn mã chuỗi cung ứng bằng Content Security Policy (CSP) dựa trên nonce, Trusted Types, làm sạch HTML với DOMPurify và kiểm tra URL an toàn..
---

# Content Security Policy, Trusted Types, and DOM XSS Prevention (Gia cố Content Security Policy, Trusted Types và Phòng chống DOM XSS)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Frontend & Web Engineering | **Repository:** `vbc-official/web-security-csp-xss-hardening`
> **VI Summary:** Bảo vệ ứng dụng web trước tấn công XSS và chèn mã chuỗi cung ứng bằng Content Security Policy (CSP) dựa trên nonce, Trusted Types, làm sạch HTML với DOMPurify và kiểm tra URL an toàn.

## 1. When to Use / Khi nào kích hoạt
- Configuring or tightening `Content-Security-Policy` headers without breaking legitimate app scripts or analytics.
- Auditing and remediating dangerous DOM sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `document.write`, `javascript:` URLs).
- Rendering user-authored HTML, Markdown, or SVG safely in rich-text viewers.
- Deploying `Content-Security-Policy-Report-Only` telemetry and Trusted Types enforcement.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Never use `'unsafe-inline'` or `'unsafe-eval'` in `script-src` in production; use cryptographic per-request nonces with `'strict-dynamic'` or SHA-256 hashes.
- Eliminate raw HTML sinks (`innerHTML`, `dangerouslySetInnerHTML`) wherever possible; when HTML rendering is mandatory, sanitize immediately before sink assignment with DOMPurify.
- Validate all user-supplied `href` and `src` URLs against an explicit protocol allowlist (`https:`, `http:`, `mailto:`) to block `javascript:` and `data:` XSS.
- Roll out strict CSP via `Content-Security-Policy-Report-Only` first to catch legitimate third-party breakages before enforcing.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **App Framework & Hosting** | SSR/Edge server (Next.js middleware, Nginx, Cloudflare, Express) capable of generating per-request nonces and headers. |
| **Third-Party Scripts & Origins** | Legitimate analytics, payment (Stripe), font, image, and API origins required by the app. |
| **HTML / Rich-Text Surfaces** | Places where Markdown, CMS HTML, SVG uploads, or `postMessage` payloads are rendered or processed. |
| **Reporting Endpoint** | Destination URL (`report-to` / `report-uri`) for CSP violation telemetry. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
### Step 1: Audit DOM Sinks and Unsafe URLs
  - Search the codebase for `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `new Function`, and `v-html`.
  - Audit dynamic `<a href={userUrl}>`, `<iframe src>`, and `window.open` calls for `javascript:` or `data:text/html` injection.

### Step 2: Sanitize HTML and Lock Down SVG/URLs
  - Wrap unavoidable HTML rendering with `DOMPurify.sanitize(html, { USE_PROFILES: { html: true } })` and forbid `<script>`, `<iframe>`, and `on*` attributes.
  - Add a `safeHref(url)` helper using `new URL(url, origin)` that permits only `http:`, `https:`, and `mailto:` protocols.

### Step 3: Design Nonce-Based Strict CSP Header
  - Generate a 128-bit+ cryptographic random nonce per SSR request and attach it to `<script nonce={nonce}>` and the CSP header.
  - Configure `default-src 'self'; script-src 'nonce-...' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';` plus explicit `connect-src`/`img-src`.

### Step 4: Enable Trusted Types and PostMessage Origin Checks
  - Enforce `require-trusted-types-for 'script'` with a single audited `DOMPurify` Trusted Types policy where browser support/requirements allow.
  - Verify every `window.addEventListener('message', ...)` handler checks `event.origin` strictly against an exact origin allowlist.

### Step 5: Deploy Report-Only and Validate Enforcement
  - Ship `Content-Security-Policy-Report-Only` first, monitor violation reports in staging/production, then switch to enforcing `Content-Security-Policy`.
  - Verify with CSP Evaluator / DevTools that no `'unsafe-inline'` script fallback or missing `object-src 'none'` gaps remain.

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Strict CSP Baseline: `object-src 'none'; base-uri 'none'; frame-ancestors 'none';` must always be present to block plugin, base-tag, and clickjacking attacks.
- Protocol Allowlist Rule: `const ALLOWED_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);` - reject all other URL schemes before rendering `href`.
- PostMessage Rule: never check `event.origin.includes('example.com')`; use exact equality `if (event.origin !== EXPECTED_ORIGIN) return;`.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Allowlisting entire CDN domains like `https://cdn.jsdelivr.net` or `*.googleapis.com` in `script-src`, which attackers can bypass by hosting malicious JSONP/Angular payloads on the same CDN.
- [!] Sanitizing HTML on the server days earlier and trusting it raw on the client without sanitizing at the render boundary.
- [!] Serving user-uploaded `.svg` files inline on the same origin, allowing embedded `<script>` tags in SVG to execute under the app's origin.

### Verification Checklist
- [ ] Audit report and remediation of all unsafe DOM sinks and URL bindings.
- [ ] Reusable `safeHref` validator and DOMPurify sanitization wrapper.
- [ ] Per-request nonce CSP middleware/header configuration with `Report-Only` rollout plan.
- [ ] Verified `postMessage` origin checks and zero CSP console violations on key flows.
