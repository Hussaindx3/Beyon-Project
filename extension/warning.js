// The warning page (DC-49): why RAN Guard stopped a site, and what the person can do. Every text from the address
// is written with textContent, never as HTML.

import { checkLink, shown } from "./links.js";
import { allowRule } from "./dnr.js";

const SHOWN_LENGTH = 500;
const address = location.hash.slice(1);         // as the browser wrote it: after the first "#"
const $ = (id) => document.getElementById(id);

async function thisTab() {
  return chrome.tabs.getCurrent();
}

async function allowAndOpen(host) {
  const tab = await thisTab();
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  const id = Math.max(1000, ...rules.map((rule) => rule.id)) + 1;
  await chrome.declarativeNetRequest.updateSessionRules({ addRules: [allowRule(id, tab.id, host)] });
  location.replace(address);
}

async function goBack() {
  if (history.length > 1) {
    history.back();
  } else {
    const tab = await thisTab();
    await chrome.tabs.remove(tab.id);
  }
}

function show(result) {
  const blocked = result.verdict === "BLOCK";
  $("card").className = `card ${blocked ? "block" : "warn"}`;
  $("badge").textContent = blocked ? "BLOCKED" : "WARNING";
  $("title").textContent = blocked ? "RAN Guard stopped this site" : "Check this site before you open it";
  $("lead").textContent = blocked
    ? "Its address is dangerous or on the block list, so it cannot be opened from here."
    : "RAN Guard found something unusual in its address. Go back unless you know and trust this site.";
  $("host").textContent = result.host || "-";
  const written = shown(address);
  $("address").textContent = written.length > SHOWN_LENGTH ? `${written.slice(0, SHOWN_LENGTH)}…` : written;
  $("reasons").replaceChildren(...result.reasons.map((reason) => {
    const item = document.createElement("li");
    item.textContent = reason.message;
    return item;
  }));
  document.title = `RAN Guard: ${blocked ? "blocked" : "warning"}`;
  if (!blocked) {
    const go = $("continue");
    go.hidden = false;
    go.textContent = `Continue to ${result.host}`;
    go.addEventListener("click", () => allowAndOpen(result.host), { once: true });
  }
  $("back").focus();
}

$("back").addEventListener("click", goBack);

if (/^https?:\/\//i.test(address)) {
  const result = checkLink(address);
  if (result.verdict === "ALLOW") {
    allowAndOpen(result.host);                   // nothing found after all: open it, and do not ask again here
  } else {
    show(result);
  }
} else {
  $("title").textContent = "Nothing to check";
  $("lead").textContent = "This page shows RAN Guard's warnings about a site. No site was given.";
}
