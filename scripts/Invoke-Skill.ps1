<#
.SYNOPSIS
PowerShell runner for standalone skill repository web-security-csp-xss-hardening.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal', 'Playbook')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/web-security-csp-xss-hardening'
)

$ErrorActionPreference = 'Stop'
$SkillId = '020'
$SkillSlug = 'web-security-csp-xss-hardening'
$RepoUrl = 'https://github.com/vbc-official/web-security-csp-xss-hardening.git'

$RequiredInputs = @(
    @{ Field = 'App Framework & Hosting'; Detail = 'SSR/Edge server (Next.js middleware, Nginx, Cloudflare, Express) capable of generating per-request nonces and headers.' },
    @{ Field = 'Third-Party Scripts & Origins'; Detail = 'Legitimate analytics, payment (Stripe), font, image, and API origins required by the app.' },
    @{ Field = 'HTML / Rich-Text Surfaces'; Detail = 'Places where Markdown, CMS HTML, SVG uploads, or `postMessage` payloads are rendered or processed.' },
    @{ Field = 'Reporting Endpoint'; Detail = 'Destination URL (`report-to` / `report-uri`) for CSP violation telemetry.' }
)
$Checklist = @(
    'Audit report and remediation of all unsafe DOM sinks and URL bindings.',
    'Reusable `safeHref` validator and DOMPurify sanitization wrapper.',
    'Per-request nonce CSP middleware/header configuration with `Report-Only` rollout plan.',
    'Verified `postMessage` origin checks and zero CSP console violations on key flows.'
)

$WorkflowSteps = @(
    @{ Step = 'Audit DOM Sinks and Unsafe URLs'; Actions = @('Search the codebase for `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `new Function`, and `v-html`.', 'Audit dynamic `<a href={userUrl}>`, `<iframe src>`, and `window.open` calls for `javascript:` or `data:text/html` injection.') },
    @{ Step = 'Sanitize HTML and Lock Down SVG/URLs'; Actions = @('Wrap unavoidable HTML rendering with `DOMPurify.sanitize(html, { USE_PROFILES: { html: true } })` and forbid `<script>`, `<iframe>`, and `on*` attributes.', 'Add a `safeHref(url)` helper using `new URL(url, origin)` that permits only `http:`, `https:`, and `mailto:` protocols.') },
    @{ Step = 'Design Nonce-Based Strict CSP Header'; Actions = @('Generate a 128-bit+ cryptographic random nonce per SSR request and attach it to `<script nonce={nonce}>` and the CSP header.', 'Configure `default-src ''self''; script-src ''nonce-...'' ''strict-dynamic''; object-src ''none''; base-uri ''self''; frame-ancestors ''none'';` plus explicit `connect-src`/`img-src`.') },
    @{ Step = 'Enable Trusted Types and PostMessage Origin Checks'; Actions = @('Enforce `require-trusted-types-for ''script''` with a single audited `DOMPurify` Trusted Types policy where browser support/requirements allow.', 'Verify every `window.addEventListener(''message'', ...)` handler checks `event.origin` strictly against an exact origin allowlist.') },
    @{ Step = 'Deploy Report-Only and Validate Enforcement'; Actions = @('Ship `Content-Security-Policy-Report-Only` first, monitor violation reports in staging/production, then switch to enforcing `Content-Security-Policy`.', 'Verify with CSP Evaluator / DevTools that no `''unsafe-inline''` script fallback or missing `object-src ''none''` gaps remain.') }
)
$Rules = @(
    'Strict CSP Baseline: `object-src ''none''; base-uri ''none''; frame-ancestors ''none'';` must always be present to block plugin, base-tag, and clickjacking attacks.',
    'Protocol Allowlist Rule: `const ALLOWED_PROTOCOLS = new Set([''http:'', ''https:'', ''mailto:'']);` - reject all other URL schemes before rendering `href`.',
    'PostMessage Rule: never check `event.origin.includes(''example.com'')`; use exact equality `if (event.origin !== EXPECTED_ORIGIN) return;`.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Content Security Policy, Trusted Types, and DOM XSS Prevention'
            Category = 'Frontend & Web Engineering'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Playbook' {
        Write-Output "Playbook for $SkillSlug ($SkillId)"
        for ($i = 0; $i -lt $WorkflowSteps.Count; $i++) {
            Write-Output ("{0}. {1}" -f ($i + 1), $WorkflowSteps[$i].Step)
            foreach ($act in $WorkflowSteps[$i].Actions) { Write-Output "   - $act" }
        }
        Write-Output "Rules:"
        foreach ($r in $Rules) { Write-Output "  * $r" }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
