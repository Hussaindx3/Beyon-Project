// RAN Guard for the browser (DC-49): the service worker. It only installs the network rules of dnr.js, which the
// browser then applies by itself before any page loads.
//
// Nothing about the pages a person opens is stored or sent: no address leaves the browser, and the only memory
// is the browser's own session rules for the sites the person chose to continue to (gone when it closes). The
// extension cannot read the pages themselves, nor the browsing history.

import { RULES } from "./rules.js";
import { buildRules } from "./dnr.js";

const WARNING_PAGE = chrome.runtime.getURL("warning.html");

async function installRules() {
  const old = await chrome.declarativeNetRequest.getDynamicRules();
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: old.map((rule) => rule.id),
    addRules: buildRules(WARNING_PAGE, RULES),
  });
}

chrome.runtime.onInstalled.addListener(installRules);
chrome.runtime.onStartup.addListener(installRules);
