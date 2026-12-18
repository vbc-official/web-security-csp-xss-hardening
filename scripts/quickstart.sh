#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="020"
SKILL_SLUG="web-security-csp-xss-hardening"
REPO_URL="https://github.com/vbc-official/web-security-csp-xss-hardening.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "App Framework & Hosting" "SSR/Edge server (Next.js middleware, Nginx, Cloudflare, Express) capable of generating per-request nonces and headers."
  printf '  - %s: %s\n' "Third-Party Scripts & Origins" "Legitimate analytics, payment (Stripe), font, image, and API origins required by the app."
  printf '  - %s: %s\n' "HTML / Rich-Text Surfaces" "Places where Markdown, CMS HTML, SVG uploads, or `postMessage` payloads are rendered or processed."
  printf '  - %s: %s\n' "Reporting Endpoint" "Destination URL (`report-to` / `report-uri`) for CSP violation telemetry."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Audit report and remediation of all unsafe DOM sinks and URL bindings."
  printf '%s\n' "2. [ ] Reusable `safeHref` validator and DOMPurify sanitization wrapper."
  printf '%s\n' "3. [ ] Per-request nonce CSP middleware/header configuration with `Report-Only` rollout plan."
  printf '%s\n' "4. [ ] Verified `postMessage` origin checks and zero CSP console violations on key flows."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
