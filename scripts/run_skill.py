#!/usr/bin/env python3
"""Python runner and input validator for web-security-csp-xss-hardening."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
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
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
