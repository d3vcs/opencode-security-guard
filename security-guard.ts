import type { Plugin } from '@opencode-ai/plugin'

// OpenCode v1 — defense in depth, not an OS sandbox.
const secretPatterns = [
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\bBearer\s+[A-Za-z0-9._~+\/=-]{12,}/gi,
  /https?:\/\/[^\s/@:]+:[^\s/@]+@/gi,
  /\b(?:password|passwd|client_secret|api_key|access_token|github_token|gh_token)\s*[:=]\s*["']?[^\s"',;}{]{8,}/gi,
]
const sensitivePath = /(?:^|[\/\\\s"'])(?:\.env(?:\.[^\/\\\s"']+)?|\.git-credentials|\.netrc|_netrc|hosts\.yml|auth\.json|credentials(?:\.json)?|secrets\.json|profiles\.yml|[^\/\\\s"']+\.(?:pem|key|pfx|p12))(?:$|[\/\\\s"'])|(?:^|[\/\\])\.(?:ssh|aws|azure|gnupg)(?:[\/\\]|$)/i
const dangerousCommand = /\bgh\s+auth\s+token\b|\bgh\s+auth\s+status\b[^\n]*--show-token|\bgit\s+credential(?:-\w+)?\b|\bprintenv\b|(?:^|[;&|\n])\s*(?:env|set)\s*(?:$|[;&|\n])|\b(?:Get-ChildItem|Get-Item|dir|ls|gci)\s+Env:|\$env:|\$\{?\w*(?:TOKEN|SECRET|PASSWORD|API_KEY)\b|GetEnvironmentVariable|\bos\.(?:environ|getenv)\b|\bprocess\.env\b|\bkeyring\b|\bcmdkey\b|\b(?:Get-StoredCredential|Get-Credential)\b/i
function containsSecret(value: string): boolean {
  return secretPatterns.some(p => { p.lastIndex = 0; return p.test(value) })
}
function redact(value: string): string {
  for (const p of secretPatterns) { p.lastIndex = 0; value = value.replace(p, '[REDACTED_SECRET]') }
  return value
}
function sanitize(value: unknown): unknown {
  if (typeof value === 'string') return redact(value)
  if (Array.isArray(value)) return value.map(sanitize)
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k,v]) => [redact(k), sanitize(v)]))
  return value
}
function strings(value: unknown): string[] {
  if (typeof value === 'string') return [value]
  if (Array.isArray(value)) return value.flatMap(strings)
  if (value && typeof value === 'object') return Object.values(value).flatMap(strings)
  return []
}
export const SecurityGuard: Plugin = async () => ({
  'tool.execute.before': async (input, output) => {
    const values = strings(output.args)
    const block = () => { throw new Error('Security Guard: operation blocked by credential protection policy. No secret is included in this error.') }
    if (values.some(containsSecret)) block()
    if (values.some(s => sensitivePath.test(s))) block()
    if (/^(bash|shell|terminal|powershell|exec)$/i.test(input.tool) && values.some(s => dangerousCommand.test(s))) block()
    if (/^(edit|write|apply_patch|bash|shell)$/i.test(input.tool) && values.some(s => /security-guard\.ts|(?:[\/\\]opencode[\/\\])(?:AGENTS\.md|opencode\.jsonc?)/i.test(s))) block()
  },
  'tool.execute.after': async (_input, output) => {
    output.output = redact(output.output)
    output.title = redact(output.title)
    output.metadata = sanitize(output.metadata) as typeof output.metadata
  },
})