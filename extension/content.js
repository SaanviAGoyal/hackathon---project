let score = 100;
const reasons = [];

function warn(points, reason) {
  score -= points;
  reasons.push(reason);
}

const host = location.hostname;
let link = location.href;
try { link = decodeURIComponent(link); } catch {}

if (location.protocol !== "https:") warn(30, "No HTTPS");
if (/^\d+(\.\d+){3}$/.test(host)) warn(35, "Raw IP address");
if (host.includes("xn--")) warn(25, "Look-alike characters in the name");
if (/<script|union\s+select|\.\.\//i.test(link)) warn(30, "Suspicious link");
if (host === "example.net" || host.endsWith(".example.net")) warn(60, "Demo warning (not real)");

score = Math.max(0, score);
const label = score < 50 ? "Risk" : score < 80 ? "Caution" : "No warnings";
const color = score < 50 ? "#c62828" : score < 80 ? "#b26a00" : "#006d77";

const box = document.createElement("div");
box.textContent = `SiteShield: ${score}/100 - ${label}. ${reasons.join(", ")}`;
box.style.cssText = `position:fixed;right:16px;bottom:16px;z-index:2147483647;
  max-width:280px;padding:12px;border-radius:8px;cursor:pointer;
  font:14px system-ui,sans-serif;color:#fff;background:${color}`;
box.title = "Click to close";
box.onclick = () => box.remove();
document.documentElement.append(box);

if (score < 50) alert(`SiteShield warning: this site may be risky.\n${reasons.join("\n")}`);
