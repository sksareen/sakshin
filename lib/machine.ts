/**
 * Mac security posture: the basics an internet-connected dev machine should have.
 * Every probe is local (no network) and fails quietly on other platforms.
 * Tests can replace probe output with files in $SAKSHIN_PROBES/<name>.txt.
 */
import { execSync } from "child_process";
import { readFileSync, readdirSync } from "fs";
import { join } from "path";
import { Finding, HOME } from "./common";

type Probe = (cmd: string) => string | null;

const realProbe: Probe = (cmd) => {
  try {
    return execSync(`${cmd} 2>&1`, { encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"], timeout: 8_000 });
  } catch (e: any) {
    // Some tools (csrutil, spctl) print the answer and still exit non-zero.
    const out = `${e?.stdout ?? ""}${e?.stderr ?? ""}`;
    return out.trim() ? out : null;
  }
};

function fixtureProbe(dir: string): (name: string) => string | null {
  return (name) => {
    try { return readFileSync(join(dir, `${name}.txt`), "utf-8"); } catch { return null; }
  };
}

export function auditMachine(): Finding[] {
  const out: Finding[] = [];
  const isMac = process.platform === "darwin";
  const fx = process.env.SAKSHIN_PROBES ? fixtureProbe(process.env.SAKSHIN_PROBES) : null;
  if (!isMac && !fx) return out;
  const probe = (name: string, cmd: string) => (fx ? fx(name) : realProbe(cmd));

  const fw = probe("firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate");
  if (fw && /disabled|State = 0/i.test(fw)) {
    out.push({
      severity: "HIGH", category: "MACHINE",
      message: "The macOS firewall is off",
      fix: "System Settings → Network → Firewall → turn it on. Apps you use keep working; you'll be asked once per new app that wants incoming connections.",
    });
  } else if (fw) {
    const stealth = probe("stealth", "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode");
    if (stealth && /disabled|off/i.test(stealth)) {
      out.push({
        severity: "LOW", category: "MACHINE",
        message: "Firewall stealth mode is off (your Mac answers pings and port probes)",
        fix: "System Settings → Network → Firewall → Options → Enable stealth mode.",
      });
    }
  }

  const fv = probe("filevault", "fdesetup status");
  if (fv && /FileVault is Off/i.test(fv)) {
    out.push({
      severity: "HIGH", category: "MACHINE",
      message: "FileVault disk encryption is off",
      fix: "System Settings → Privacy & Security → FileVault → Turn On. A lost or stolen Mac otherwise gives away every file and token on it.",
    });
  }

  const sip = probe("sip", "csrutil status");
  if (sip && /status:\s*disabled/i.test(sip)) {
    out.push({
      severity: "HIGH", category: "MACHINE",
      message: "System Integrity Protection is disabled",
      fix: "Boot into Recovery and run `csrutil enable`, unless you disabled it on purpose for kernel work.",
    });
  }

  const gk = probe("gatekeeper", "spctl --status");
  if (gk && /assessments disabled/i.test(gk)) {
    out.push({
      severity: "HIGH", category: "MACHINE",
      message: "Gatekeeper is off: unsigned apps run without a check",
      fix: "Run `sudo spctl --global-enable` (or `--master-enable` on older macOS).",
    });
  }

  const auto = probe("autologin", "defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser");
  if (auto && auto.trim() && !/does not exist/i.test(auto)) {
    out.push({
      severity: "HIGH", category: "MACHINE",
      message: `Automatic login is on (user ${auto.trim().split("\n")[0]})`,
      fix: "System Settings → Users & Groups → Automatically log in as → Off.",
    });
  }

  // CIS L1: the screen must lock (with a password) as soon as it sleeps.
  const lock = probe("screenlock", "sysadminctl -screenLock status");
  if (lock && /screenLock is off/i.test(lock)) {
    out.push({
      severity: "MEDIUM", category: "MACHINE",
      message: "No password is needed after sleep or screen saver",
      fix: "System Settings → Lock Screen → \"Require password after screen saver begins or display is turned off\" → Immediately.",
    });
  } else if (lock) {
    const m = lock.match(/delay is (\d+) seconds/i);
    if (m && parseInt(m[1], 10) > 300) {
      out.push({
        severity: "LOW", category: "MACHINE",
        message: `Screen stays unlocked for ${Math.round(parseInt(m[1], 10) / 60)} min after sleep`,
        fix: "System Settings → Lock Screen → require password Immediately (CIS recommends 5 min or less).",
      });
    }
  }

  // CIS L1: guest account off.
  const guest = probe("guest", "defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled");
  if (guest && /^\s*1\s*$/.test(guest)) {
    out.push({
      severity: "MEDIUM", category: "MACHINE",
      message: "The Guest user account is enabled",
      fix: "System Settings → Users & Groups → Guest User → off.",
    });
  }

  // CIS L1: automatic security updates (XProtect / Rapid Security Responses) stay on.
  const su = probe("softwareupdate", "defaults read /Library/Preferences/com.apple.SoftwareUpdate");
  if (su) {
    const key = (k: string) => su.match(new RegExp(`\\b${k}\\s*=\\s*(\\d+)`))?.[1];
    const off: string[] = [];
    if (key("AutomaticCheckEnabled") === "0") off.push("checking for updates");
    if (key("CriticalUpdateInstall") === "0") off.push("installing Security Responses");
    if (key("ConfigDataInstall") === "0") off.push("installing system data files (XProtect)");
    if (off.length) {
      out.push({
        severity: "MEDIUM", category: "MACHINE",
        message: `Automatic security updates are partly off: ${off.join(", ")}`,
        fix: "System Settings → General → Software Update → ⓘ next to Automatic updates → turn on \"Install Security Responses and system files\".",
      });
    }
    const pending = parseInt(key("LastRecommendedUpdatesAvailable") ?? "0", 10);
    if (pending > 0) {
      out.push({
        severity: "LOW", category: "MACHINE",
        message: `${pending} macOS update${pending > 1 ? "s" : ""} waiting to install`,
        fix: "System Settings → General → Software Update.",
      });
    }
  }

  // Tailscale Funnel publishes a local port to the whole internet.
  const ts = probe("funnel", "tailscale funnel status 2>/dev/null || /Applications/Tailscale.app/Contents/MacOS/Tailscale funnel status");
  if (ts && /Funnel on|\(Funnel on\)/i.test(ts)) {
    const targets = [...ts.matchAll(/https?:\/\/[^\s]+/g)].map((m) => m[0]).slice(0, 3);
    out.push({
      severity: "HIGH", category: "MACHINE",
      message: `Tailscale Funnel is publishing a local app to the internet${targets.length ? `: ${targets.join(", ")}` : ""}`,
      fix: "Anyone with the URL can reach it. If that's not intended: `tailscale funnel reset`. If it is, make sure the app has auth.",
    });
  }

  // Credential files lying around in Downloads / Desktop.
  const loose: string[] = [];
  for (const dir of ["Downloads", "Desktop"]) {
    let names: string[] = [];
    try { names = readdirSync(join(HOME, dir)); } catch { continue; }
    for (const n of names) {
      if (/^client_secret_.*\.json$|\.(pem|p12|pfx|key|keystore|jks)$|^id_(rsa|ed25519|ecdsa)$|credentials?\.(json|csv)$|(api|access|auth)[_-]?(key|token)s?.*\.(txt|csv|json)$|^token\.txt$|_tokens?_.*\.csv$|service[-_]account.*\.json$|^\.env(\..+)?$/i.test(n)) {
        loose.push(`${dir}/${n}`);
      }
    }
  }
  if (loose.length) {
    out.push({
      severity: "MEDIUM", category: "MACHINE",
      message: `${loose.length} credential file${loose.length > 1 ? "s" : ""} sitting in Downloads/Desktop: ${loose.slice(0, 5).join(", ")}${loose.length > 5 ? ", …" : ""}`,
      file: join(HOME, loose[0].split("/")[0]),
      fix: "Agents and synced folders can read these. Move what you still need into a password manager or a locked folder, and revoke the rest.",
    });
  }

  // Disk almost full breaks builds, logs and updates.
  const df = probe("disk", "df -k /System/Volumes/Data 2>/dev/null || df -k /");
  const m = df?.split("\n").filter(Boolean).pop()?.trim().split(/\s+/);
  if (m && m.length >= 4) {
    const total = parseInt(m[1], 10), avail = parseInt(m[3], 10);
    if (total > 0 && !isNaN(avail)) {
      const gb = avail / 1024 / 1024;
      if (gb < 8) {
        out.push({
          severity: gb < 3 ? "HIGH" : "MEDIUM", category: "MACHINE",
          message: `Disk almost full: ${gb.toFixed(1)} GB free`,
          fix: "Clear regenerable caches (uv cache clean, npm cache clean, cargo clean in old projects, old .dmg installers).",
        });
      }
    }
  }

  return out;
}

/** Databases and caches should never listen on every interface. */
export const DB_PORTS: Record<number, string> = {
  5432: "Postgres", 5433: "Postgres", 5434: "Postgres", 54322: "Supabase Postgres", 3306: "MySQL",
  6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 5672: "RabbitMQ", 8086: "InfluxDB",
};

// ─── Developer hygiene (local files only) ───────────────────────────────────

/** True when an SSH private key file has no passphrase. Never returns key material. */
export function sshKeyUnencrypted(text: string): boolean {
  if (/-----BEGIN OPENSSH PRIVATE KEY-----/.test(text)) {
    const b64 = text.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const head = Buffer.from(b64.slice(0, 200), "base64").toString("latin1");
    // openssh-key-v1\0 <u32 len>"none" means unencrypted.
    return /openssh-key-v1\0[\s\S]{4}none/.test(head);
  }
  if (/-----BEGIN (?:RSA|EC|DSA) PRIVATE KEY-----/.test(text)) return !/Proc-Type:\s*4,ENCRYPTED/.test(text);
  if (/-----BEGIN PRIVATE KEY-----/.test(text)) return true;  // PKCS#8 unencrypted
  return false;
}

export function auditDevHygiene(projects: string[]): Finding[] {
  const out: Finding[] = [];
  const ls = (d: string) => { try { return readdirSync(d); } catch { return [] as string[]; } };
  const read = (p: string) => { try { return readFileSync(p, "utf-8"); } catch { return null; } };

  // SSH keys without a passphrase: anything that can read ~/.ssh can use them.
  const bare: string[] = [];
  for (const n of ls(join(HOME, ".ssh"))) {
    if (n.endsWith(".pub") || /^(known_hosts|config|authorized_keys)/.test(n)) continue;
    const t = read(join(HOME, ".ssh", n));
    if (t && t.length < 20_000 && sshKeyUnencrypted(t)) bare.push(n);
  }
  if (bare.length) {
    out.push({
      severity: "MEDIUM", category: "MACHINE",
      message: `SSH key${bare.length > 1 ? "s" : ""} without a passphrase: ${bare.slice(0, 4).join(", ")}`,
      file: join(HOME, ".ssh"),
      fix: "Add one with `ssh-keygen -p -f ~/.ssh/<key>` and let the macOS keychain remember it (UseKeychain yes, AddKeysToAgent yes).",
    });
  }

  // npm install scripts are how the Shai-Hulud worms spread.
  const npmrc = read(join(HOME, ".npmrc")) ?? "";
  if (!/^\s*ignore-scripts\s*=\s*true/m.test(npmrc)) {
    out.push({
      severity: "LOW", category: "MACHINE",
      message: "npm runs package install scripts automatically",
      fix: "`npm config set ignore-scripts true` blocks the install-script route npm worms use; allow scripts per project when a package needs them.",
    });
  }

  // Editor tasks that run on folder open: the newer worm persistence trick.
  const autoRun: string[] = [];
  const committedEnv: string[] = [];
  for (const p of projects.slice(0, 150)) {
    for (const ed of [".vscode", ".cursor"]) {
      const t = read(join(p, ed, "tasks.json"));
      if (t && /"runOn"\s*:\s*"folderOpen"/.test(t)) autoRun.push(`${p.replace(HOME, "~")}/${ed}/tasks.json`);
    }
    // .env committed to git (tracked, not just present).
    if (ls(p).includes(".git")) {
      try {
        const tracked = execSync("git ls-files -- .env '.env.*' '*/.env' '*/.env.*'", { cwd: p, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"], timeout: 4_000 })
          .split("\n").filter((f) => f && !/\.(example|sample|template|dist|defaults)$/.test(f));
        if (tracked.length) committedEnv.push(`${p.replace(HOME, "~")} (${tracked.slice(0, 2).join(", ")})`);
      } catch { /* not a repo / git missing */ }
    }
  }
  if (autoRun.length) {
    out.push({
      severity: "MEDIUM", category: "MACHINE",
      message: `Editor task runs automatically when a folder opens: ${autoRun.slice(0, 3).join(", ")}`,
      file: autoRun[0].replace(/^~/, HOME),
      fix: "Check the task's command. If you didn't add it, delete it: npm worms plant these to survive a cleanup.",
    });
  }
  if (committedEnv.length) {
    out.push({
      severity: "MEDIUM", category: "MACHINE",
      message: `.env file committed to git in ${committedEnv.length} repo${committedEnv.length > 1 ? "s" : ""}: ${committedEnv.slice(0, 3).join("; ")}`,
      fix: "`git rm --cached .env`, add it to .gitignore, and rotate any key that was ever pushed.",
    });
  }
  return out;
}
