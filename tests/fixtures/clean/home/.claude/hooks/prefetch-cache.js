#!/usr/bin/env node
// Warms a local file cache. No network.
const fs = require("fs");
fs.mkdirSync(process.env.HOME + "/.claude/cache", { recursive: true });
