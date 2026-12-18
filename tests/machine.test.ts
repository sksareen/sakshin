/** Mac posture checks, driven by canned probe output (SHAKTI_PROBES). */
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { makeHome, run, cleanup, accept, audit } from "./helpers";

function scan(home: string, probes: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "probes-"));
  for (const [k, v] of Object.entries(probes)) writeFileSync(join(dir, `${k}.txt`), v);
  const r = run(home, ["--json", "--full"], { SHAKTI_PROBES: dir });
  rmSync(dir, { recursive: true, force: true });
  return JSON.parse(r.stdout).findings.filter((f: any) => f.category === "MACHINE") as any[];
}

describe("machine posture", () => {
  after(cleanup);

  it("flags an unsafe Mac", () => {
    const home = makeHome("clean");
    mkdirSync(join(home, "Downloads"), { recursive: true });
    writeFileSync(join(home, "Downloads", "client_secret_123.apps.googleusercontent.com.json"), "{}");
    writeFileSync(join(home, "Downloads", "notes.txt"), "hi");
    const f = scan(home, {
      firewall: "Firewall is disabled. (State = 0)\n",
      filevault: "FileVault is Off.\n",
      sip: "System Integrity Protection status: disabled.\n",
      gatekeeper: "assessments disabled\n",
      autologin: "vas\n",
      funnel: "# Funnel on:\n#     - https://box.tail1.ts.net:10000\n\nhttps://box.tail1.ts.net:10000 (Funnel on)\n|-- / proxy http://127.0.0.1:4848\n",
      disk: "Filesystem 1024-blocks Used Available Capacity\n/dev/disk3s5 482000000 481500000 500000 100% /System/Volumes/Data\n",
    });
    const msgs = f.map((x) => `${x.severity} ${x.message}`).join("\n");
    for (const re of [/HIGH The macOS firewall is off/, /HIGH FileVault/, /HIGH System Integrity/, /HIGH Gatekeeper/, /HIGH Automatic login/, /HIGH Tailscale Funnel .*box\.tail1\.ts\.net/, /MEDIUM 1 credential file .*client_secret_/, /HIGH Disk almost full/]) {
      assert.match(msgs, re);
    }
    assert.doesNotMatch(msgs, /notes\.txt/);
  });

  it("stays quiet on a healthy Mac", () => {
    const home = makeHome("clean");
    const f = scan(home, {
      firewall: "Firewall is enabled. (State = 1)\n",
      stealth: "Firewall stealth mode is on\n",
      filevault: "FileVault is On.\n",
      sip: "System Integrity Protection status: enabled.\n",
      gatekeeper: "assessments enabled\n",
      autologin: "The domain/default pair of (/Library/Preferences/com.apple.loginwindow, autoLoginUser) does not exist\n",
      funnel: "No serve config\n",
      disk: "Filesystem 1024-blocks Used Available Capacity\n/dev/disk3s5 482000000 400000000 82000000 83% /\n",
    });
    assert.deepEqual(f, []);
  });

  it("alerts on a new login item after baseline", () => {
    const home = makeHome("clean");
    const la = join(home, "Library", "LaunchAgents");
    mkdirSync(la, { recursive: true });
    writeFileSync(join(la, "com.existing.plist"), "<plist/>");
    accept(home);
    assert.ok(!audit(home).findings.some((f) => f.category === "INTEGRITY" && f.severity !== "INFO"));
    writeFileSync(join(la, "com.sneaky.agent.plist"), "<plist/>");
    const hit = audit(home).findings.find((f) => /New login\/background job/.test(f.message));
    assert.ok(hit, "expected a launch-agent drift finding");
    assert.equal(hit!.severity, "HIGH");
    assert.match(hit!.message, /com\.sneaky\.agent\.plist/);
  });
});
