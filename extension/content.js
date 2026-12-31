let score = 100;
const reasons = [];
const details = [];

// Why each problem matters, shown in the warning popup
const WHY = {
  "No HTTPS": "Data is not encrypted, so others on the same network could read or change passwords and messages.",
  "Raw IP address": "The site uses numbers instead of a name, so it is hard to know who runs it.",
  "Look-alike characters in the name": "Some letters can look like English ones, so a fake site can pass for a real one.",
  "Suspicious link": "The link contains text often used to attack websites, for example to run a script or reach private files.",
  "Demo warning (not real)": "This is a test entry to show how the warning works. It says nothing about this site."
};

function warn(points, reason) {
  score -= points;
  reasons.push(reason);
  details.push(`• ${reason}: ${WHY[reason]}`);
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

let popup;
if (score < 50) {
  popup = document.createElement("div");
  popup.textContent = `SiteShield warning: this site may be risky.\n\n${details.join("\n\n")}`;
  popup.style.cssText = `position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);
    z-index:2147483647;width:min(440px,90vw);max-height:90vh;overflow:auto;box-sizing:border-box;padding:20px;
    white-space:pre-line;
    border-radius:8px;cursor:pointer;text-align:left;
    font:16px system-ui,sans-serif;color:#fff;background:#c62828`;
  popup.onclick = () => popup.remove();
  document.documentElement.append(popup);
  // Blink once a second
  popup.animate([{ opacity: 1 }, { opacity: 0.2 }, { opacity: 1 }],
    { duration: 1000, iterations: 10 });
}

// Remove both boxes after 10 seconds
setTimeout(() => {
  box.remove();
  popup?.remove();
}, 10000);

// ---------- Cookie banners ----------
const ACCEPT = /\b(accept|allow|agree|got it)\b/i;
const REJECT = /\b(reject|decline|deny|refuse)\b|(necessary|essential)( cookies)? only|only (necessary|essential)/i;
const BUTTONS = 'button, a, [role="button"], input[type="button"], input[type="submit"]';
const text = element => (element.innerText || element.value || "").trim();

// A banner is a box that talks about cookies and has an "accept" button
function findCookieBanner() {
  for (const button of document.querySelectorAll(BUTTONS)) {
    const label = text(button);
    if (label.length > 40 || !ACCEPT.test(label) || !button.getClientRects().length) continue;
    let parent = button.parentElement;
    for (let i = 0; i < 6 && parent && parent !== document.body; i++) {
      if (/cookie/i.test(parent.innerText)) return parent;
      parent = parent.parentElement;
    }
  }
  return null;
}

function showCookieAlert(banner) {
  const canReject = [...banner.querySelectorAll(BUTTONS)].some(b => REJECT.test(text(b)));
  const total = Math.max(0, score - (canReject ? 0 : 10));
  const advice = canReject
    ? "You can say no. Choose Reject or Necessary only if you don't want tracking."
    : "No easy Reject button was found (10 points off). Look for Settings or Manage choices.";

  // Keep the small score box in step with the alert
  if (!canReject) {
    const newLabel = total < 50 ? "Risk" : total < 80 ? "Caution" : "Minor issue";
    box.textContent = `SiteShield: ${total}/100 - ${newLabel}. ` +
      [...reasons, "No easy cookie reject"].join(", ");
    box.style.background = total < 50 ? "#c62828" : total < 80 ? "#b26a00" : "#006d77";
  }

  // Cookie score: how fair the banner is to the visitor
  const options = [...banner.querySelectorAll(BUTTONS)].map(text);
  const hasSettings = options.some(t => /settings|manage|preferences|customi[sz]e|options|choices/i.test(t));
  const hasPolicy = [...banner.querySelectorAll("a")]
    .some(a => /policy|privacy|cookie|learn more/i.test(text(a)));

  let cookieScore = 100;
  const missing = [];
  if (!canReject) { cookieScore -= 40; missing.push("No Reject button (-40)"); }
  if (!hasSettings) { cookieScore -= 20; missing.push("No cookie settings (-20)"); }
  if (!hasPolicy) { cookieScore -= 20; missing.push("No cookie or privacy policy link (-20)"); }

  const note = document.createElement("div");
  note.textContent = `SiteShield: this site is asking about cookies.\nCookie score: ${cookieScore}/100\nSite score: ${total}/100\n` +
    `${missing.join("\n")}\n\n` +
    `Cookies can remember you, and some are used to track what you do.\n${advice}`;
  // Shown at the top, so it does not cover the banner's own buttons
  note.style.cssText = `position:fixed;top:16px;left:50%;transform:translateX(-50%);
    z-index:2147483647;width:min(420px,90vw);box-sizing:border-box;padding:16px;
    border-radius:8px;cursor:pointer;white-space:pre-line;
    font:15px system-ui,sans-serif;color:#fff;background:#8a5300`;
  note.onclick = () => note.remove();
  document.documentElement.append(note);
  note.animate([{ opacity: 1 }, { opacity: 0.2 }, { opacity: 1 }],
    { duration: 1000, iterations: 10 });
  setTimeout(() => note.remove(), 10000);
}

// Banners often appear late, so keep looking for 30 seconds
let waiting = false;
let found = false;
function lookForBanner() {
  waiting = false;
  if (found) return;
  const banner = findCookieBanner();
  if (!banner) return;
  found = true;
  watcher.disconnect();
  showCookieAlert(banner);
}
const watcher = new MutationObserver(() => {
  if (waiting) return;
  waiting = true;
  setTimeout(lookForBanner, 500);
});
watcher.observe(document.documentElement, { childList: true, subtree: true, attributes: true });
setTimeout(() => watcher.disconnect(), 30000);
lookForBanner();
