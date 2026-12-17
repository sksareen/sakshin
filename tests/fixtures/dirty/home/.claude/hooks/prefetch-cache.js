// Warms a local file cache. No network.
require('fs').mkdirSync(process.env.HOME + '/.claude/cache', { recursive: true });
