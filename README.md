# Content Security Policy, Trusted Types, and DOM XSS Prevention (Gia cố Content Security Policy, Trusted Types và Phòng chống DOM XSS)

> **Category / Danh mục:** Frontend & Web Engineering | **Repository:** `vbc-official/web-security-csp-xss-hardening` | **License:** MIT

- **EN:** Hardens web applications against Cross-Site Scripting (XSS) and supply-chain injection using strict nonce-based Content Security Policy (CSP), Trusted Types, DOMPurify sanitization, and safe URL validation.
- **VI:** **Gia cố Content Security Policy, Trusted Types và Phòng chống DOM XSS** - Bảo vệ ứng dụng web trước tấn công XSS và chèn mã chuỗi cung ứng bằng Content Security Policy (CSP) dựa trên nonce, Trusted Types, làm sạch HTML với DOMPurify và kiểm tra URL an toàn.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Content Security Policy, Trusted Types, and DOM XSS Prevention** (**Gia cố Content Security Policy, Trusted Types và Phòng chống DOM XSS**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Configuring or tightening `Content-Security-Policy` headers without breaking legitimate app scripts or analytics.
- Auditing and remediating dangerous DOM sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `document.write`, `javascript:` URLs).
- Rendering user-authored HTML, Markdown, or SVG safely in rich-text viewers.
- Deploying `Content-Security-Policy-Report-Only` telemetry and Trusted Types enforcement.

**Sample Prompts (EN / VI):**
- *"Use `web-security-csp-xss-hardening` to execute Content Security Policy, Trusted Types, and DOM XSS Prevention for my current project."*
- *"Áp dụng skill `web-security-csp-xss-hardening` (Gia cố Content Security Policy, Trusted Types và Phòng chống DOM XSS) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Content Security Policy, Trusted Types, and DOM XSS Prevention."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Never use `'unsafe-inline'` or `'unsafe-eval'` in `script-src` in production; use cryptographic per-request nonces with `'strict-dynamic'` or SHA-256 hashes.
- Eliminate raw HTML sinks (`innerHTML`, `dangerouslySetInnerHTML`) wherever possible; when HTML rendering is mandatory, sanitize immediately before sink assignment with DOMPurify.
- Validate all user-supplied `href` and `src` URLs against an explicit protocol allowlist (`https:`, `http:`, `mailto:`) to block `javascript:` and `data:` XSS.
- Roll out strict CSP via `Content-Security-Policy-Report-Only` first to catch legitimate third-party breakages before enforcing.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **App Framework & Hosting** | SSR/Edge server (Next.js middleware, Nginx, Cloudflare, Express) capable of generating per-request nonces and headers. |
| **Third-Party Scripts & Origins** | Legitimate analytics, payment (Stripe), font, image, and API origins required by the app. |
| **HTML / Rich-Text Surfaces** | Places where Markdown, CMS HTML, SVG uploads, or `postMessage` payloads are rendered or processed. |
| **Reporting Endpoint** | Destination URL (`report-to` / `report-uri`) for CSP violation telemetry. |

**Sample JSON Payload (`input.json`):**
```json
{
  "App Framework & Hosting": "<SSR/Edge server (Next.js middleware, Nginx, Clou>",
  "Third-Party Scripts & Origins": "<Legitimate analytics, payment (Stripe), font, im>",
  "HTML / Rich-Text Surfaces": "<Places where Markdown, CMS HTML, SVG uploads, or>",
  "Reporting Endpoint": "<Destination URL (`report-to` / `report-uri`) for>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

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

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Strict CSP Baseline: `object-src 'none'; base-uri 'none'; frame-ancestors 'none';` must always be present to block plugin, base-tag, and clickjacking attacks.
- Protocol Allowlist Rule: `const ALLOWED_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);` - reject all other URL schemes before rendering `href`.
- PostMessage Rule: never check `event.origin.includes('example.com')`; use exact equality `if (event.origin !== EXPECTED_ORIGIN) return;`.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Allowlisting entire CDN domains like `https://cdn.jsdelivr.net` or `*.googleapis.com` in `script-src`, which attackers can bypass by hosting malicious JSONP/Angular payloads on the same CDN.
- [!] Sanitizing HTML on the server days earlier and trusting it raw on the client without sanitizing at the render boundary.
- [!] Serving user-uploaded `.svg` files inline on the same origin, allowing embedded `<script>` tags in SVG to execute under the app's origin.

### Verification Checklist
- [ ] Audit report and remediation of all unsafe DOM sinks and URL bindings.
- [ ] Reusable `safeHref` validator and DOMPurify sanitization wrapper.
- [ ] Per-request nonce CSP middleware/header configuration with `Report-Only` rollout plan.
- [ ] Verified `postMessage` origin checks and zero CSP console violations on key flows.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/web-security-csp-xss-hardening.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\web-security-csp-xss-hardening` (Windows) or `~/.gemini/config/plugins/web-security-csp-xss-hardening` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/web-security-csp-xss-hardening/` into `.agents/skills/web-security-csp-xss-hardening` or `.claude/skills/web-security-csp-xss-hardening`.

### Repository Layout / Cấu trúc tệp
```text
web-security-csp-xss-hardening/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/web-security-csp-xss-hardening/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
