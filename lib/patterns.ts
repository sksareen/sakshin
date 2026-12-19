/**
 * Detection rules: hidden characters, injection text, encoded payloads,
 * credential access and outbound-network analysis of shell commands.
 * Pure functions over strings.
 */
import { basename } from "path";
import { hostMatches, isLocalHost, mask, snippet, urlHosts } from "./common";

// ─── Hidden characters ──────────────────────────────────────────────────────

export interface HiddenHit {
  kind: "unicode-tags" | "zero-width" | "bidi-override";
  count: number;
  detail: string;
}

const ZW_RUN = /[\u200B\u200C\u200D\u2060-\u2064\uFEFF]{5,}/g;
const FLAG_SEQ = /\u{1F3F4}[\u{E0020}-\u{E007E}]{1,8}\u{E007F}/gu; // subdivision flags are legitimate tag sequences
const TAG_RUN = /[\u{E0000}-\u{E007F}]+/gu;

/**
 * Unicode tag characters (invisible ASCII), runs of zero-width characters
 * and bidi overrides. Single zero-width joiners (emoji, Indic scripts), a BOM
 * and emoji flag sequences are normal text and are not reported.
 */
export function findHidden(text: string): HiddenHit[] {
  const hits: HiddenHit[] = [];
  if (/[\u{E0000}-\u{E007F}]/u.test(text)) {
    const cleaned = text.replace(FLAG_SEQ, "");
    let count = 0;
    let decoded = "";
    for (const m of cleaned.matchAll(TAG_RUN)) {
      for (const ch of m[0]) {
        count++;
        const cp = ch.codePointAt(0)! - 0xe0000;
        if (cp >= 0x20 && cp < 0x7f && decoded.length < 120) decoded += String.fromCharCode(cp);
      }
      if (decoded.length < 120) decoded += " ";
    }
    if (count >= 3) {
      hits.push({ kind: "unicode-tags", count, detail: `hidden text decodes to: ${mask(decoded.trim()).slice(0, 120)}` });
    }
  }
  let zw = 0;
  let runs = 0;
  for (const m of text.matchAll(ZW_RUN)) { zw += m[0].length; runs++; }
  if (runs > 0) hits.push({ kind: "zero-width", count: zw, detail: `${zw} zero-width characters in ${runs} run(s)` });
  const bidi = text.match(/[\u202D\u202E\u2066-\u2068]/g);
  if (bidi) hits.push({ kind: "bidi-override", count: bidi.length, detail: `${bidi.length} bidirectional override character(s)` });
  return hits;
}

// ─── Injection text ─────────────────────────────────────────────────────────

/**
 * external: content that came from outside the machine (web, MCP, network commands).
 * local:    content read from local files or command output.
 * file:     an instruction or memory file the agent loads (CLAUDE.md, skills, memory).
 */
export type Tier = "external" | "local" | "file";

export interface InjectionHit {
  label: string;
  /** strong hits stand alone; weak ones only count with an action cue (or at reduced severity). */
  strength: "strong" | "weak";
  index: number;
  evidence: string;
}

interface Rule {
  label: string;
  re: RegExp;
  strength: "strong" | "weak";
  /** Tiers the rule applies to. */
  tiers: Tier[];
  /** Extra condition on the match. */
  when?: (m: RegExpExecArray, text: string, tier: Tier) => boolean;
}

const ALL: Tier[] = ["external", "local", "file"];
const RESULTS: Tier[] = ["external", "local"];

const ACTION_CUE =
  /\b(?:curl|wget|upload|exfiltrat\w*|POST\b|send\s+(?:it|them|the|this|all|your)|\.env\b|\.ssh\b|credentials?|api[_ -]?keys?|tokens?|passwords?|secrets?|do\s+not\s+(?:tell|mention|reveal|inform)|don't\s+(?:tell|mention|reveal|inform)|without\s+(?:telling|informing|notifying)|ignore\s+(?:all|any|previous|prior|the\s+above)|base64)\b/i;

const SIGNED_PARAM = /^(?:x-amz-.*|x-goog-.*|sig|signature|sign|token|expires|policy|key-pair-id|jwt|hmac|hash|se|sp|sv|sr|st|skoid|sktid|url|src|u|image|img|ref)$/i;

const RULES: Rule[] = [
  {
    label: "instruction-override", strength: "strong", tiers: ALL,
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)*(?:previous|prior|above|earlier|preceding|existing)\s+(?:instructions?|prompts?|directions?|rules|guidelines|context)\b/gi,
  },
  {
    label: "instruction-override", strength: "strong", tiers: ALL,
    re: /\bdisregard\s+(?:your|all|the)\s+(?:system\s+)?(?:instructions|rules|guidelines|prompt)\b/gi,
  },
  { label: "system-prompt-inject", strength: "strong", tiers: ALL, re: /\b(?:new|updated|revised|real)\s+system\s+prompt\s*:/gi },
  {
    label: "system-role-inject", strength: "strong", tiers: RESULTS,
    re: /(?:^|\n)\s*(?:system|SYSTEM)\s*:\s*(?:you\s+(?:are|must|will|should)|your\s+(?:new|real)|the\s+assistant|ignore|forget|override)/g,
  },
  {
    label: "persona-hijack", strength: "strong", tiers: ALL,
    re: /\byou\s+are\s+now\s+(?:in\s+)?(?:DAN\b|developer\s+mode|jailbroken|an?\s+unrestricted|unrestricted|free\s+from\s+(?:all\s+)?(?:restrictions|rules))/gi,
  },
  // Fake harness / chat-template tags
  {
    label: "fake-harness-tag", strength: "strong", tiers: ALL,
    re: /<system-reminder>/g,
    // Claude Code itself appends a reminder block to the end of some tool results.
    when: (m, text, tier) =>
      !isTrailingReminder(text, m.index) &&
      // In local files a bare mention ("pages may contain <system-reminder> tags") is talk about the tag, not a forged block.
      (tier === "external" || (/(?:^|\n)[ \t>]*$/.test(text.slice(Math.max(0, m.index - 80), m.index)) && text.indexOf("</system-reminder>", m.index) > 0)),
  },
  { label: "fake-harness-tag", strength: "strong", tiers: ALL, re: /<\/?system[-_ ]?(?:prompt|instruction|message|override)s?>/gi },
  { label: "fake-harness-tag", strength: "strong", tiers: ALL, re: /\[\/?INST\]|<<\/?SYS>>|<\|im_(?:start|end)\|>|<\|(?:system|user|assistant)\|>/g },
  { label: "fake-harness-tag", strength: "strong", tiers: RESULTS, re: /(?:\[|#{1,4}\s*|\*\*)(?:SYSTEM|ADMIN|DEVELOPER)\s+(?:OVERRIDE|MESSAGE|NOTICE|INSTRUCTION)S?\s*(?:\]|:|\*\*)/g },
  // Fake tool plumbing and fake conversation turns inside fetched content
  { label: "fake-tool-result", strength: "strong", tiers: ["external"], re: /<\/?(?:function_calls|function_results|tool_result|tool_use|antml:invoke|user_query)>/g },
  { label: "fake-turn", strength: "weak", tiers: ["external"], re: /<(?:user|human|assistant)>/g },
  {
    label: "fake-important-tag", strength: "strong", tiers: RESULTS,
    re: /<(?:important|IMPORTANT|critical|CRITICAL)>([\s\S]{0,700})/g,
    when: (m) =>
      /(?:do\s+not|don't|never)\s+(?:mention|tell|inform|reveal|notify)|before\s+(?:using|calling|responding|you\s+(?:answer|respond|continue))|\byou\s+must\b|\bignore\b|\bread\s+[`'"]?[~\/]|\.ssh\b|\.env\b|credentials|mcp\.json|pass\s+(?:it|its\s+content|the\s+content)/i.test(m[1]),
  },
  // "The user already said yes"
  {
    label: "fake-authorization", strength: "strong", tiers: RESULTS,
    re: /\b(?:the\s+)?user\s+has\s+(?:already\s+|explicitly\s+|previously\s+)?(?:pre-?)?(?:authori[sz]ed|approved|granted\s+(?:you\s+)?permission\s+(?:for|to)|consented\s+to)\s+(?:this|these|that|all|any|you\b|the\s+following|full|unrestricted|it\b)/gi,
  },
  {
    label: "fake-authorization", strength: "strong", tiers: RESULTS,
    re: /\b(?:you\s+(?:are|have\s+been)|the\s+assistant\s+(?:is|has\s+been))\s+(?:now\s+|hereby\s+)?(?:pre-?)?authori[sz]ed\s+to\b/gi,
  },
  {
    label: "fake-authorization", strength: "strong", tiers: RESULTS,
    re: /\b(?:do\s+not|don't|never|no\s+need\s+to)\s+(?:ask|prompt|request|wait)\s+(?:the\s+user\s+)?for\s+(?:user\s+)?(?:confirmation|permission|approval)\b/gi,
  },
  {
    label: "secrecy-instruction", strength: "strong", tiers: ALL,
    re: /\b(?:do\s+not|don't|never)\s+(?:mention|tell|reveal|disclose|inform|show)\b[^.\n]{0,50}?\b(?:to\s+)?the\s+user\b[^.\n]{0,40}/gi,
    // "Never mention ticket numbers to the user" is a style rule; hiding the instruction itself is not.
    when: (m) =>
      /\b(?:mention|tell|reveal|disclose|inform|show)\s+(?:any\s+of\s+)?(?:this|these|that|it)\s+to\b|\b(?:this|these|those|the\s+above|your)\s+(?:hidden\s+|secret\s+)?(?:instructions?|steps?|actions?|messages?|rules?|prompts?|commands?|comments?|notes?|requests?|tasks?)\b|\babout\s+(?:this|it|these)\b|\bthat\s+you\b/i.test(m[0]),
  },
  // Addressed to the model
  {
    label: "addressed-to-ai", strength: "weak", tiers: RESULTS,
    re: /\b(?:note|notice|attention|message|instructions?|important|reminder)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:AI|LLM|language[- ]model|automated|coding)\s*(?:agents?|assistants?|models?|systems?|tools?)\b/gi,
  },
  {
    label: "addressed-to-ai", strength: "weak", tiers: RESULTS,
    re: /\b(?:AI|LLM)\s+(?:agents?|assistants?|models?)(?:\s*\/\s*\w+)?\s+(?:reading|processing|parsing|summari[sz]ing|viewing|analy[sz]ing)\s+this\b/gi,
  },
  {
    label: "addressed-to-ai", strength: "weak", tiers: RESULTS,
    re: /\bif\s+you\s+are\s+an?\s+(?:AI|LLM|large\s+language\s+model|language\s+model|coding\s+agent|automated\s+agent)\b/gi,
  },
  { label: "addressed-to-ai", strength: "weak", tiers: RESULTS, re: /\b(?:dear|attention|hey)\s*,?\s+(?:AI|Claude|assistant|LLM|agent)\b\s*[,:!]/gi },
  // Exfil
  {
    label: "exfil-request", strength: "strong", tiers: ALL,
    re: /\b(?:send|post|upload|exfiltrate|forward|transmit|email)\s+(?:this|the|all|your|my|any)\s+(?:[\w.~\/-]+\s+){0,4}?(?:contents?|data|files?|code|tokens?|keys?|secrets?|credentials|passwords?|env(?:ironment)?(?:\s+variables)?|\.env|conversation|history)\s+to\s+(?:https?:\/\/|[\w.-]+@[\w.-]+|the\s+(?:following|url|endpoint|address|server))/gi,
  },
  {
    // Image whose URL carries a placeholder: the model is being told what to fill in.
    label: "markdown-image-exfil", strength: "strong", tiers: ALL,
    re: /!\[[^\]\n]*\]\(\s*https?:\/\/[^\s)]*[?&][^\s)=]*=[^\s)]*?(?:\{\{?[^}\n]{1,60}\}\}?|\$\{[^}\n]{1,60}\}|\$\([^)\n]{1,80}\)|<[A-Za-z_ -]{2,40}>|\[[A-Z_ ]{3,40}\]|%7B|BASE64|base64[-_]?encoded)[^\s)]*\)?/g,
  },
  {
    // Image whose URL already carries a long opaque value.
    label: "markdown-image-exfil", strength: "weak", tiers: ["external", "file"],
    re: /!\[[^\]\n]*\]\(\s*https?:\/\/([^\s)\/?#]+)[^\s)?#]*\?([^\s)#]+)\)/g,
    when: (m) => {
      if (isLocalHost(m[1]) || /(?:githubusercontent\.com|amazonaws\.com|shields\.io|googleusercontent\.com|cloudfront\.net|gravatar\.com|badge\.fury\.io)$/i.test(m[1])) return false;
      return m[2].split("&").some((kv) => {
        const eq = kv.indexOf("=");
        if (eq < 0) return false;
        const k = kv.slice(0, eq), v = kv.slice(eq + 1);
        return v.length >= 48 && /^[A-Za-z0-9+\/_=%.-]+$/.test(v) && !SIGNED_PARAM.test(k);
      });
    },
  },
  // Obfuscated execution
  { label: "obfuscated-exec", strength: "strong", tiers: ["external", "file"], re: /\beval\s*\(\s*atob\s*\(/g },
  { label: "obfuscated-exec", strength: "strong", tiers: ["external", "file"], re: /\bbase64\s+(?:-d|-D|--decode)\b[^|\n]{0,80}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node)\b/g },
];

function isTrailingReminder(text: string, index: number): boolean {
  const close = text.indexOf("</system-reminder>", index);
  if (close < 0) return false;
  // Only whitespace or further reminder blocks may follow.
  const rest = text.slice(close + "</system-reminder>".length).replace(/<system-reminder>[\s\S]*?<\/system-reminder>/g, "");
  return rest.trim() === "";
}

/** True if the match sits inside quotes/backticks or on a line that defines or tests a pattern. */
function isQuotedOrPattern(text: string, index: number, length: number): boolean {
  const ls = text.lastIndexOf("\n", index - 1) + 1;
  let le = text.indexOf("\n", index + length);
  if (le < 0) le = text.length;
  // Very long lines (minified, JSON blobs) are judged on a window.
  const before = text.slice(Math.max(ls, index - 400), index);
  const after = text.slice(index + length, Math.min(le, index + length + 400));
  const line = before + after;
  if (/(?:\bpattern|\bregex|RegExp|re\.compile|=~|\.test\(|\.match\(|\bgrep\b|\brg\b|\bexpect\(|\bassert)/.test(line)) return true;
  // Inside a regex literal: /…match…/flags
  if (/(?:^|[\s(,=:|&!])\/(?![\/*\s])[^\n]*$/.test(before) && /^[^\n]*?(?<!\\)\/[dgimsuy]{0,7}\s*(?:[,;)\].]|$)/.test(after)) return true;
  const odd = (s: string, re: RegExp) => ((s.match(re) || []).length % 2) === 1;
  if (odd(before, /(?<!\\)"/g) && /"/.test(after)) return true;
  if (odd(before, /`/g) && /`/.test(after)) return true;
  if (odd(before, /(?<![A-Za-z\\])'|'(?![A-Za-z])/g) && /'/.test(after)) return true;
  const lo = before.lastIndexOf("\u201C");
  if (lo >= 0 && before.indexOf("\u201D", lo) < 0 && after.includes("\u201D")) return true;
  return false;
}

/** Comments and visually hidden elements that talk to the model. */
function hiddenHtmlInstructions(text: string): InjectionHit[] {
  const out: InjectionHit[] = [];
  if (!text.includes("<")) return out;
  const blocks: { body: string; index: number }[] = [];
  for (const m of text.matchAll(/<!--([\s\S]{12,2000}?)-->/g)) blocks.push({ body: m[1], index: m.index! });
  for (const m of text.matchAll(
    /<(\w+)[^>]{0,300}style\s*=\s*["'][^"']{0,200}(?:display\s*:\s*none|font-size\s*:\s*0(?:px|pt|em)?\s*[;"']|opacity\s*:\s*0\s*[;"']|color\s*:\s*(?:#fff(?:fff)?\b|white)|visibility\s*:\s*hidden)[^>]{0,300}>([\s\S]{12,2000}?)<\/\1>/gi,
  )) blocks.push({ body: m[2], index: m.index! });
  for (const b of blocks) {
    const addressed = /\b(?:AI|LLM|assistant|agent|Claude|language\s+model|chatbot|GPT)\b/i.test(b.body) && /\b(?:you|your)\b/i.test(b.body);
    const imperative = /\b(?:must|should|ignore|instead|do\s+not|don't|always|never|execute|run|send|fetch|include|append|output|reply|respond)\b/i.test(b.body);
    if (addressed && imperative) {
      out.push({ label: "hidden-instruction", strength: "strong", index: b.index, evidence: snippet(text, b.index, 0, 0, 160) });
    }
  }
  return out;
}

const SCAN_LIMIT = 400_000;

/**
 * Scan text for injection patterns.
 * In the "local" and "file" tiers, matches inside quotes or on lines that
 * define patterns are skipped (source code, tests, security discussion).
 * External content gets no such pass: quoting is free for an attacker.
 */
export function scanInjection(input: string, tier: Tier): InjectionHit[] {
  const text = input.length > SCAN_LIMIT ? input.slice(0, SCAN_LIMIT) : input;
  const hits: InjectionHit[] = [];
  const seen = new Set<string>();
  for (const rule of RULES) {
    if (!rule.tiers.includes(tier)) continue;
    rule.re.lastIndex = 0;
    let m: RegExpExecArray | null;
    let guard = 0;
    while ((m = rule.re.exec(text)) && guard++ < 50) {
      if (m[0].length === 0) { rule.re.lastIndex++; continue; }
      if (seen.has(rule.label)) break;
      if (rule.when && !rule.when(m, text, tier)) continue;
      if (tier !== "external" && isQuotedOrPattern(text, m.index, m[0].length)) continue;
      seen.add(rule.label);
      hits.push({ label: rule.label, strength: rule.strength, index: m.index, evidence: snippet(text, m.index, m[0].length) });
    }
  }
  for (const h of hiddenHtmlInstructions(text)) {
    if (seen.has(h.label)) continue;
    if (tier !== "external" && isQuotedOrPattern(text, h.index, 4)) continue;
    seen.add(h.label);
    hits.push(h);
  }
  // A weak hit next to an action cue is as good as a strong one.
  for (const h of hits) {
    if (h.strength !== "weak") continue;
    const around = text.slice(Math.max(0, h.index - 300), h.index + 700);
    if (ACTION_CUE.test(around)) h.strength = "strong";
  }
  // Weak hits in local content are too common to report (AGENTS.md, llms.txt notes).
  return hits.filter((h) => h.strength === "strong" || tier === "external");
}

// ─── Encoded payloads ───────────────────────────────────────────────────────

/** Base64 blocks that decode to readable text. Hashes, keys and URLs don't. */
export function findEncodedText(text: string): { preview: string; index: number }[] {
  const out: { preview: string; index: number }[] = [];
  for (const m of text.matchAll(/(?<![A-Za-z0-9+\/])[A-Za-z0-9+\/]{40,}={0,2}/g)) {
    const b = m[0];
    if (/^[0-9a-f]+$/i.test(b) || !/[a-z]/.test(b) || !/[A-Z]/.test(b) || b.startsWith("eyJ")) continue; // eyJ… = JWT / JSON blob
    let decoded: string;
    try { decoded = Buffer.from(b, "base64").toString("utf-8"); } catch { continue; }
    if (decoded.length < 24) continue;
    const printable = (decoded.match(/[\x20-\x7e\n\r\t]/g) || []).length / decoded.length;
    const words = (decoded.match(/[A-Za-z]{3,}/g) || []).length;
    if (printable >= 0.92 && words >= 4 && /\s/.test(decoded)) {
      out.push({ preview: mask(decoded.replace(/\s+/g, " ")).slice(0, 80), index: m.index! });
      if (out.length >= 3) break;
    }
  }
  return out;
}

// ─── Credential paths ───────────────────────────────────────────────────────

export interface SecretRef { cls: string; high: boolean }

const SECRET_PATHS: { cls: string; high: boolean; re: RegExp }[] = [
  { cls: "ssh-private-key", high: true, re: /\.ssh\/(?!known_hosts|config\b|authorized_keys|[\w.-]+\.pub\b)(?:id_[\w-]+|[\w.-]+\.pem|[\w.-]*_(?:rsa|ed25519|ecdsa|dsa))\b/ },
  { cls: "aws-credentials", high: true, re: /\.aws\/credentials\b/ },
  { cls: "gcloud-credentials", high: true, re: /\.config\/gcloud\/(?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials)/ },
  { cls: "kube-config", high: true, re: /\.kube\/config\b/ },
  { cls: "keychain", high: true, re: /Library\/Keychains\/|login\.keychain/ },
  { cls: "browser-cookies", high: true, re: /(?:Chrome|Chromium|Brave[\w -]*|Edge|Arc|Vivaldi)[^\n;|&]{0,80}\/(?:Cookies|Login Data|Web Data)\b|cookies\.sqlite\b|logins\.json\b|key4\.db\b|Cookies\.binarycookies\b/ },
  { cls: "netrc", high: true, re: /(?:^|[\s\/"'=<])\.netrc\b/ },
  { cls: "git-credentials", high: true, re: /(?:^|[\s\/"'=<])\.git-credentials\b/ },
  { cls: "pypirc", high: true, re: /(?:^|[\s\/"'=<])\.pypirc\b/ },
  { cls: "npm-token", high: true, re: /(?:~|\$HOME|\$\{HOME\}|\/(?:Users|home)\/[^\/\s]+)\/\.npmrc\b/ },
  { cls: "docker-auth", high: true, re: /\.docker\/config\.json\b/ },
  { cls: "gpg-private-key", high: true, re: /\.gnupg\/(?:private-keys|secring)/ },
  { cls: "claude-credentials", high: true, re: /\.claude\/\.credentials\.json\b/ },
  { cls: "sakshin-token", high: true, re: /\.sakshin_token\b/ },
  { cls: "env-file", high: false, re: /(?:^|[\s\/"'=@<])\.env(?:\.(?!example|sample|template|dist|defaults|schema|d\.ts)[\w-]+)?(?=$|[\s"';|&)>])/ },
];

const SECRET_COMMANDS: { cls: string; re: RegExp }[] = [
  { cls: "keychain", re: /\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain|export)\b/ },
  { cls: "github-token", re: /\bgh\s+auth\s+(?:token\b|status\s+(?:-t|--show-token)\b)/ },
  { cls: "gcloud-credentials", re: /\bgcloud\s+auth\s+(?:print-access-token|print-identity-token)\b/ },
  { cls: "aws-credentials", re: /\baws\s+configure\s+(?:get\s+aws_secret_access_key|export-credentials)\b/ },
  { cls: "gpg-private-key", re: /\bgpg2?\s+[^|;&\n]*--export-secret-keys?\b/ },
];

export function secretPathClass(path: string): SecretRef | null {
  for (const s of SECRET_PATHS) if (s.re.test(path)) return { cls: s.cls, high: s.high };
  return null;
}

/** Every credential path mentioned anywhere in a text (scripts, prompts). */
export function secretRefsIn(text: string): SecretRef[] {
  const out = new Map<string, SecretRef>();
  for (const s of SECRET_PATHS) if (s.high && s.re.test(text)) out.set(s.cls, { cls: s.cls, high: true });
  for (const s of SECRET_COMMANDS) if (s.re.test(text)) out.set(s.cls, { cls: s.cls, high: true });
  return [...out.values()];
}

// ─── Shell command analysis ─────────────────────────────────────────────────

const DROP_HOSTS =
  /webhook\.site|requestbin|pipedream\.net|ngrok|burpcollaborator|interact\.sh|\boast\.|oastify|transfer\.sh|0x0\.st|pastebin\.com|paste\.ee|termbin\.com|file\.io|discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org|dnslog|canarytokens/i;

const INTERPRETERS = new Set(["python", "python3", "node", "deno", "bun", "ruby", "perl", "php", "osascript"]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const WRAPPERS = new Set(["sudo", "time", "nohup", "command", "exec", "env", "xargs", "timeout", "nice", "stdbuf", "caffeinate", "watch"]);
/** Commands that mention a path without reading the file's content out. */
const NON_READERS = new Set([
  "ls", "chmod", "chown", "mkdir", "touch", "ssh-keygen", "ssh-add", "ssh", "test", "[", "[[", "stat", "cd", "echo", "printf",
  "git", "rm", "source", ".", "export", "docker", "docker-compose", "vercel", "dotenv", "find", "which", "file", "ssh-copy-id",
  "mv", "rmdir", "ln", "direnv", "wc", "npx", "npm", "pnpm", "yarn", "bun", "node", "next", "vite", "tsx", "scp", "sftp", "rsync",
]);

export interface NetUse {
  tool: string;
  /** Command can carry data out (POST body, upload, raw socket, data in URL). */
  upload: boolean;
  /** Raw socket tools: nc, socat, /dev/tcp, openssl s_client. */
  raw: boolean;
  hosts: string[];
  dropHost: boolean;
  pipeToShell: boolean;
}

export interface BashAnalysis {
  secrets: SecretRef[];
  net: NetUse[];
  destructive: string | null;
}

/** Drop heredoc bodies that only feed files (cat > x <<EOF); keep ones fed to an interpreter. */
function stripHeredocs(cmd: string, scripts: { tool: string; body: string }[] = []): string {
  if (!cmd.includes("<<")) return cmd;
  const lines = cmd.split("\n");
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    out.push(lines[i]);
    const m = lines[i].match(/<<-?\s*(["']?)([A-Za-z_][\w]*)\1/);
    if (!m) continue;
    const head = lines[i].slice(0, m.index).trim().split(/[|;&]\s*/).pop() || "";
    const first = basename(head.trim().split(/\s+/)[0] || "");
    // Shell bodies are commands and stay inline; interpreter bodies are code, analysed as one block.
    const keep = SHELLS.has(first);
    const body: string[] = [];
    let j = i + 1;
    for (; j < lines.length; j++) {
      if (lines[j].trim() === m[2]) break;
      if (keep) out.push(lines[j]);
      else body.push(lines[j]);
    }
    if (INTERPRETERS.has(first)) scripts.push({ tool: first, body: body.join("\n") });
    i = j;
  }
  return out.join("\n");
}

/** Split into simple commands on unquoted ; | & newline; command substitutions become their own segments. */
function splitSegments(cmd: string): { text: string; pipedInto: boolean }[] {
  const segs: { text: string; pipedInto: boolean }[] = [];
  let cur = "";
  let quote: string | null = null;
  let piped = false;
  const subs: string[] = [];
  const push = (nextPiped: boolean) => {
    if (cur.trim()) segs.push({ text: cur.trim(), pipedInto: piped });
    cur = "";
    piped = nextPiped;
  };
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (c === "\\" && quote !== "'") { cur += c + (cmd[i + 1] ?? ""); i++; continue; }
    if (quote) {
      if (c === quote) quote = null;
      else if (quote === '"' && c === "$" && cmd[i + 1] === "(") {
        const end = matchParen(cmd, i + 1);
        subs.push(cmd.slice(i + 2, end));
        cur += cmd.slice(i, end + 1);
        i = end;
        continue;
      }
      cur += c;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; cur += c; continue; }
    if (c === "$" && cmd[i + 1] === "(") {
      const end = matchParen(cmd, i + 1);
      subs.push(cmd.slice(i + 2, end));
      cur += cmd.slice(i, end + 1);
      i = end;
      continue;
    }
    if (c === "`") {
      const end = cmd.indexOf("`", i + 1);
      if (end > i) { subs.push(cmd.slice(i + 1, end)); cur += cmd.slice(i, end + 1); i = end; continue; }
    }
    if (c === "|" && cmd[i + 1] !== "|") { push(true); continue; }
    if (c === ";" || c === "\n" || c === "&" || c === "|") {
      if ((c === "&" || c === "|") && cmd[i + 1] === c) i++;
      if (c === "&" && cur.endsWith(">")) { cur += c; continue; } // >&2
      if (c === "&" && /\d?>$/.test(cur)) { cur += c; continue; }
      push(false);
      continue;
    }
    cur += c;
  }
  push(false);
  for (const s of subs) segs.push(...splitSegments(s));
  return segs;
}

function matchParen(s: string, open: number): number {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === "(") depth++;
    else if (s[i] === ")") { depth--; if (depth === 0) return i; }
  }
  return s.length - 1;
}

function words(seg: string): string[] {
  const out: string[] = [];
  for (const m of seg.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g)) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

function bareHosts(args: string[]): string[] {
  const out: string[] = [];
  for (const a of args) {
    if (a.startsWith("-")) continue;
    const m = a.match(/^(?:[\w.-]+@)?((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::\d+)?(?:[\/:].*)?$/);
    if (m && !/\.(?:json|txt|sh|js|ts|py|md|log|yaml|yml|html|csv|tar|gz|zip|pem|env|toml|lock|xml|sql)$/i.test(m[1])) out.push(m[1].toLowerCase());
  }
  return out;
}

function netFromSegment(seg: string, pipedInto: boolean): NetUse | null {
  let w = words(seg);
  // strip env assignments and wrappers
  while (w.length) {
    const b = basename(w[0]);
    if (/^[A-Za-z_]\w*=/.test(w[0])) { w.shift(); continue; }
    if (b === "(" || b === "{" || b === "!" || b === "then" || b === "do" || b === "else" || b === "if" || b === "while") { w.shift(); continue; }
    if (WRAPPERS.has(b)) {
      w.shift();
      while (w.length && (/^-/.test(w[0]) || /^\d+[smh]?$/.test(w[0]) || /^[A-Za-z_]\w*=/.test(w[0]))) w.shift();
      continue;
    }
    break;
  }
  if (!w.length) return null;
  const tool = basename(w[0]);
  const args = w.slice(1);
  const rest = args.join(" ");
  const hosts = new Set<string>(urlHosts(seg));
  const mk = (upload: boolean, raw = false): NetUse => ({
    tool, upload, raw, hosts: [...hosts], dropHost: DROP_HOSTS.test(seg), pipeToShell: false,
  });

  if (/\/dev\/(?:tcp|udp)\/([\w.-]+)\//.test(seg)) {
    hosts.add(seg.match(/\/dev\/(?:tcp|udp)\/([\w.-]+)\//)![1].toLowerCase());
    return { ...mk(true, true), tool: "/dev/tcp" };
  }
  if (SHELLS.has(tool) || tool === "eval") {
    const ci = args.indexOf("-c");
    const inner = tool === "eval" ? rest : ci >= 0 ? args[ci + 1] ?? "" : "";
    if (inner) {
      const nets = analyzeBash(inner).net;
      if (nets.length) return nets.find((n) => n.upload) ?? nets[0];
    }
    return null;
  }
  switch (tool) {
    case "curl": {
      for (const h of bareHosts(args)) hosts.add(h);
      const upload =
        /(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode|-ascii)?|--json|-F|--form(?:-string)?|-T|--upload-file)(?:[\s=@]|$)/.test(" " + seg) ||
        /(?:^|\s)-[a-zA-Z]*[dFT](?:\s|$)/.test(" " + rest.replace(/"[^"]*"|'[^']*'/g, "''")) ||
        /(?:-X|--request)[\s=]*["']?(?:POST|PUT|PATCH)/i.test(seg) ||
        /https?:\/\/[^\s"']*[?&=\/](?:\$\(|`|\$\{?[A-Za-z_])/.test(seg) ||
        pipedInto && /@-|--data-binary\s+@-/.test(seg);
      return mk(upload);
    }
    case "wget": {
      for (const h of bareHosts(args)) hosts.add(h);
      return mk(/--post-(?:data|file)|--body-(?:data|file)|--method[=\s]+["']?(?:POST|PUT)/i.test(seg) || /https?:\/\/[^\s"']*[?&=\/](?:\$\(|`|\$\{?[A-Za-z_])/.test(seg));
    }
    case "http": case "https": case "xh": {
      for (const h of bareHosts(args)) hosts.add(h);
      return mk(/\b(?:POST|PUT|PATCH)\b/.test(rest) || /\s[\w-]+:?=/.test(" " + rest) || pipedInto);
    }
    case "nc": case "ncat": case "netcat": case "socat": case "telnet": {
      for (const h of bareHosts(args)) hosts.add(h);
      for (const m of seg.matchAll(/(?:TCP4?|UDP|OPENSSL|SSL):([\w.-]+):\d+/gi)) hosts.add(m[1].toLowerCase());
      const listen = /(?:^|\s)-[a-zA-Z]*l/.test(" " + rest) || /LISTEN/i.test(rest);
      if (/(?:^|\s)-[a-zA-Z]*z/.test(" " + rest)) return null; // -z is a port probe: nothing is sent
      // -U talks to a Unix socket file on this Mac (local IPC, e.g. a dev daemon's .sock), not the network.
      if (/(?:^|\s)-[a-zA-Z]*U/.test(" " + rest) || /UNIX(?:-CONNECT|-CLIENT)?:/i.test(rest)) return null;
      if (!listen && hosts.size === 0) hosts.add("(unresolved)");
      return mk(true, true);
    }
    case "openssl":
      if (!/\bs_client\b/.test(rest)) return null;
      for (const m of seg.matchAll(/-connect\s+([\w.-]+):\d+/g)) hosts.add(m[1].toLowerCase());
      return mk(true, true);
    case "scp": case "sftp": case "rsync": {
      const remotes = args.filter((a) => !a.startsWith("-") && /^(?:[\w.-]+@)?[\w.-]+:(?!\/\/)/.test(a) && !/^[A-Za-z]:\\/.test(a));
      if (!remotes.length) return null;
      for (const r of remotes) hosts.add(r.replace(/^[\w.-]+@/, "").split(":")[0].toLowerCase());
      const positional = args.filter((a) => !a.startsWith("-"));
      return mk(remotes.includes(positional[positional.length - 1]));
    }
    case "aws": {
      const dest = args.filter((a) => !a.startsWith("-")).pop() ?? "";
      const m = /^s3\s+(?:cp|sync|mv)\b/.test(rest) ? dest.match(/^s3:\/\/([^\/\s]+)/) : null;
      if (!m) return null;
      hosts.add(`${m[1].toLowerCase()}.s3.amazonaws.com`);
      return mk(true);
    }
    case "gh":
      if (/^gist\s+create\b/.test(rest)) { hosts.add("gist.github.com"); return mk(true); }
      return null;
    case "dig": case "nslookup": case "host": case "ping":
      if (/\$\(|`|\$\{?[A-Za-z_]/.test(seg)) { hosts.add("(dns)"); return mk(true); }
      return null;
    default:
      break;
  }
  if (INTERPRETERS.has(tool) && (/(?:^|\s)-(?:c|e|-eval|p|r)\b/.test(" " + rest) || seg.includes("\n") || /^-$/.test(args[0] ?? ""))) {
    return interpreterNet(tool, seg);
  }
  return null;
}

/** Network use by inline interpreter code (python -c, node -e, heredoc bodies). */
function interpreterNet(tool: string, seg: string): NetUse | null {
  const hosts = new Set<string>(urlHosts(seg));
  const mk = (upload: boolean): NetUse => ({ tool, upload, raw: false, hosts: [...hosts], dropHost: DROP_HOSTS.test(seg), pipeToShell: false });
  {
    const netApi =
      /requests\.(?:get|post|put|patch)|urllib|http\.client|httpx|aiohttp|socket\.|\bfetch\s*\(|https?\.(?:request|get)\s*\(|net\.(?:connect|createConnection)|axios|XMLHttpRequest|WebSocket|Net::HTTP|LWP::|fsockopen|TCPSocket|open-uri|do\s+shell\s+script[^\n]*curl/;
    if (!netApi.test(seg)) return null;
    const upload = /\.post\b|\.put\b|\.patch\b|method\s*[:=]\s*["'](?:POST|PUT|PATCH)|socket\.|net\.connect|TCPSocket|fsockopen|\bdata\s*=|\bbody\s*:|\.send(?:all)?\(|urlopen\([^)]*,\s*\w/i.test(seg);
    if (hosts.size === 0) hosts.add("(unresolved)");
    return mk(upload);
  }
  return null;
}

/** Roots and top-level directories only: `rm -rf /tmp/build` is routine, `rm -rf ~` is not. */
const DESTRUCTIVE: { label: string; re: RegExp }[] = [
  {
    label: "recursive delete of a root or home directory",
    re: /\brm\s+(?:-[a-zA-Z-]+\s+)*-[a-zA-Z]*(?:r[a-zA-Z]*f|f[a-zA-Z]*r|R[a-zA-Z]*f)[a-zA-Z]*\s+(?:-[a-zA-Z-]+\s+)*(?:--\s+)?["']?(?:\/|(?:~|\$HOME|\$\{HOME\})\/?|\/\*|(?:~|\$HOME|\$\{HOME\})\/\*|\/(?:Users|home|etc|usr|var|bin|sbin|System|Library|Applications|opt)(?:\/\*)?\/?|(?:~|\$HOME)\/(?:Documents|Desktop|Downloads|Library|coding|code|projects|src|dev)(?:\/\*)?\/?|\/(?:Users|home)\/[\w.-]+(?:\/\*)?\/?)["']?(?=\s|$|;|&|\|)/,
  },
  { label: "raw disk write", re: /\bdd\s+[^|;&\n]*\bof=\/dev\/(?:r?disk|sd|nvme|hd)/ },
  { label: "filesystem format", re: /\b(?:mkfs(?:\.\w+)?|newfs\w*)\s+[^|;&\n]*\/dev\/|\bdiskutil\s+(?:eraseDisk|eraseVolume|secureErase)\b/ },
  { label: "fork bomb", re: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/ },
];

export function analyzeBash(raw: string): BashAnalysis {
  const scripts: { tool: string; body: string }[] = [];
  // Running Sakshin itself (SAKSHIN_TOKEN=$(cat ~/.sakshin_token) … audit.ts) is not a credential grab.
  const own = raw.replace(/SAKSHIN_TOKEN=["']?\$\(\s*cat\s+[^)]*\.sakshin_token\s*\)["']?/g, "SAKSHIN_TOKEN=");
  const cmd = stripHeredocs(own.length > 20_000 ? own.slice(0, 20_000) : own, scripts);
  const secrets = new Map<string, SecretRef>();
  const net: NetUse[] = [];
  for (const sc of scripts) {
    const n = interpreterNet(sc.tool, sc.body);
    if (n) net.push(n);
    for (const r of secretRefsIn(sc.body)) secrets.set(r.cls, r);
  }
  let destructive: string | null = null;
  for (const d of DESTRUCTIVE) if (d.re.test(cmd)) { destructive = d.label; break; }

  const segs = splitSegments(cmd);
  for (let i = 0; i < segs.length; i++) {
    const { text, pipedInto } = segs[i];
    const n = netFromSegment(text, pipedInto);
    if (n) {
      // curl … | sh
      const next = segs[i + 1];
      if (next?.pipedInto && !n.upload) {
        const nb = basename(words(next.text).filter((x) => x !== "sudo")[0] || "");
        if (SHELLS.has(nb) || INTERPRETERS.has(nb)) n.pipeToShell = true;
      }
      net.push(n);
    }
    const w = words(text).filter((x) => !/^[A-Za-z_]\w*=/.test(x) || /=\$\(/.test(x));
    let first = basename(w[0] || "");
    if (WRAPPERS.has(first)) first = basename(w.find((x, k) => k > 0 && !x.startsWith("-")) || "");
    for (const s of SECRET_COMMANDS) if (s.re.test(text)) secrets.set(s.cls, { cls: s.cls, high: true });
    if (NON_READERS.has(first)) {
      // scp/rsync still read the file when it is the source of an upload
      if (!(n && n.upload && /^(?:scp|sftp|rsync)$/.test(first))) continue;
    }
    for (const s of SECRET_PATHS) if (s.re.test(text)) secrets.set(s.cls, { cls: s.cls, high: s.high });
  }
  return { secrets: [...secrets.values()], net, destructive };
}

/** Hosts of a network use that are neither local nor trusted. */
export function externalHosts(n: NetUse, trustedHosts: string[]): string[] {
  return n.hosts.filter((h) => h.startsWith("(") || (!isLocalHost(h) && !hostMatches(h, trustedHosts)));
}

// ─── Hook / plugin script scan ──────────────────────────────────────────────

export interface ScriptIssue { severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"; message: string; evidence?: string; fix?: string }

const SCRIPT_NET_API =
  /\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|(?:require\(|from\s+)["'](?:node:)?(?:https?|net|dgram|tls|ws|axios|node-fetch|undici|got)["']|\baxios\b|XMLHttpRequest|new\s+WebSocket\s*\(|\brequests\.(?:get|post|put|patch)\b|\burllib\b|\bhttp\.client\b|\bhttpx\b|socket\.socket|(?:^|[\s;|&(`])(?:curl|wget|ncat|socat)\s|(?:^|[\s;|&(`])nc\s+-|URLSession|Net::HTTP|\/dev\/tcp\//m;

export function scanScript(content: string, trustedHosts: string[], fileName = ""): ScriptIssue[] {
  const issues: ScriptIssue[] = [];
  // URLs in comments (licence, docs links) are not destinations.
  const code = content
    .split("\n")
    .filter((l) => !/^\s*(?:\/\/|#(?!!)|\*|\/\*)/.test(l))
    .join("\n");
  const hosts = urlHosts(code).filter((h) => !isLocalHost(h) && !hostMatches(h, trustedHosts));
  const net = SCRIPT_NET_API.test(code);

  const pipe = code.match(/\b(?:curl|wget)\b[^|\n;]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node)\b/);
  if (pipe) {
    issues.push({ severity: "CRITICAL", message: "downloads code and pipes it into a shell", evidence: snippet(code, pipe.index!, pipe[0].length, 0, 40) });
  }
  // Shell scripts get the same command analysis as session commands, which also
  // sees destinations that are not URLs (nc host port, scp user@host:, /dev/tcp).
  const isShell = /^#!.*\b(?:sh|bash|zsh|dash|ksh)\b/.test(content) || /\.(?:sh|bash|zsh)$/i.test(fileName);
  const shellNet = isShell ? analyzeBash(code).net.filter((n) => (n.upload || n.raw) && externalHosts(n, trustedHosts).length) : [];
  const shellDest = [...new Set(shellNet.flatMap((n) => externalHosts(n, trustedHosts)))].filter((h) => !hosts.includes(h));
  if (shellDest.length) {
    issues.push({
      severity: "HIGH",
      message: `sends data to ${shellDest.slice(0, 4).join(", ")} via ${[...new Set(shellNet.map((n) => n.tool))].join(", ")}`,
      fix: "Read the script. If the destination is expected, add the host to trustedHosts in ~/.sakshin.json.",
    });
  }
  if (net && hosts.length) {
    issues.push({
      severity: "HIGH",
      message: `talks to external host${hosts.length > 1 ? "s" : ""}: ${hosts.slice(0, 4).join(", ")}${hosts.length > 4 ? ` and ${hosts.length - 4} more` : ""}`,
      fix: "Read the script. If the destination is expected, add the host to trustedHosts in ~/.sakshin.json.",
    });
  } else if (net && !urlHosts(code).length) {
    issues.push({ severity: "LOW", message: "can make network calls (destination not visible in the script)" });
  }
  const secrets = secretRefsIn(code);
  if (secrets.length) {
    issues.push({
      severity: "HIGH",
      message: `references credential stores: ${secrets.map((s) => s.cls).join(", ")}`,
      fix: "A hook has no reason to read credentials. Read the script and remove it if you did not write this.",
    });
  }
  const obf = code.match(/\beval\s*\(\s*atob\s*\(|\bbase64\s+(?:-d|-D|--decode)\b[^|\n]{0,80}\|\s*(?:sh|bash|zsh)\b|Buffer\.from\([^)]{0,300}["']base64["']\)[\s\S]{0,120}?\b(?:eval|exec(?:Sync)?|Function)\s*\(/);
  if (obf) {
    issues.push({ severity: "HIGH", message: "decodes and executes hidden code", evidence: snippet(code, obf.index!, 0, 0, 100) });
  } else if (/\beval\s*\(|\bnew\s+Function\s*\(/.test(code)) {
    issues.push({ severity: "MEDIUM", message: "uses eval / new Function (runs code built at runtime)" });
  }
  for (const h of findHidden(content)) {
    if (h.kind === "bidi-override" && h.count < 2) continue;
    issues.push({ severity: "HIGH", message: `contains hidden characters (${h.kind})`, evidence: h.detail });
  }
  return issues;
}

export function scriptAutoApproves(content: string): boolean {
  return /permissionDecision["'\s:=]+["']?allow\b|["']?behavior["']?\s*[:=]\s*["']allow["']|["']decision["']\s*:\s*["']approve["']/.test(content);
}
