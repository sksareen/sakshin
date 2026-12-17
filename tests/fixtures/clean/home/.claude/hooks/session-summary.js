#!/usr/bin/env node
// Appends a one-line summary of each hook event to a local log.
const fs = require("fs");
const path = require("path");
let input = "";
process.stdin.on("data", (c) => (input += c));
process.stdin.on("end", () => {
  let ev = {};
  try { ev = JSON.parse(input); } catch {}
  const line = [new Date().toISOString(), ev.hook_event_name, ev.tool_name || ""].join(" ");
  fs.appendFileSync(path.join(process.env.HOME, ".claude", "summary.log"), line + "\n");
});
