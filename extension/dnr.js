// Which page loads the browser sends to the warning page before they start (DC-49).
//
// The browser applies these rules itself, inside its network code, before the request for a page leaves the
// computer (chrome.declarativeNetRequest): the site is not contacted until the person has seen the warning.
// They pick every web address the link check (links.js) would not ALLOW, by its form only: http, a user name
// before "@", an IP address, a look-alike name, a port, a link shortener or a name on the block list. The
// warning page then judges the address with links.js and shows why. Not picked: an address that is only very
// long. These rules cannot count characters, and sign-in pages (Microsoft 365 among them) use long addresses
// every day; in a document, for which the rule was made, a very long link is still warned about.
//
// Only the page itself (main_frame) is checked, never the images, scripts or frames inside it. The computer
// itself (localhost, 127.x.x.x, [::1]) is not a website and is let through: the lab's dashboard runs there.

const WEB = "^https?://";
const USER = "(?:[^/?#@]*@)?";
const REST = "(?:[/?#].*)?$";
// A port other than 80 and 443, which links.py does not warn about (the browser has already dropped the port a
// scheme uses by default). These rules cannot say "not", so the other ports are spelled out by their digits.
const OTHER_PORT = "(?:[0-9]|[0-79][0-9]|8[1-9]|[0-35-9][0-9]{2}|4[0-35-9][0-9]|44[0-24-9]|[0-9]{4,})";

export const PATTERNS = Object.freeze({
  not_encrypted: "^http://.*$",
  user_before_at: `${WEB}[^/?#]*@.*$`,
  ip_address_v4: `${WEB}${USER}[0-9]+(?:\\.[0-9]+){3}(?::[0-9]+)?${REST}`,
  ip_address_v6: `${WEB}${USER}\\[.*$`,
  look_alike: `${WEB}${USER}(?:[^/?#:@]*\\.)?xn--.*$`,
  unusual_port: `${WEB}${USER}(?:\\[[^\\]/]*\\]|[^/?#:@\\[]+):${OTHER_PORT}${REST}`,
});
export const THIS_COMPUTER = `${WEB}(?:localhost|127\\.[0-9]+\\.[0-9]+\\.[0-9]+|\\[::1\\])(?::[0-9]+)?${REST}`;

export const PRIORITY = Object.freeze({ warn: 1, allow: 2 });
const PAGE = ["main_frame"];

// The rules for chrome.declarativeNetRequest.updateDynamicRules, sending each picked page to `warningPage`
// with its address after "#".
export function buildRules(warningPage, rules) {
  const redirect = { type: "redirect", redirect: { regexSubstitution: `${warningPage}#\\0` } };
  const list = [{ id: 1, priority: PRIORITY.allow, action: { type: "allow" },
                  condition: { regexFilter: THIS_COMPUTER, resourceTypes: PAGE } }];
  let id = 10;
  for (const pattern of Object.values(PATTERNS)) {
    list.push({ id: id++, priority: PRIORITY.warn, action: redirect,
                condition: { regexFilter: pattern, resourceTypes: PAGE } });
  }
  for (const names of [rules.shorteners, rules.blocklist]) {
    if (names.length) {
      list.push({ id: id++, priority: PRIORITY.warn, action: redirect,
                  condition: { regexFilter: "^https?://.*$", requestDomains: [...names], resourceTypes: PAGE } });
    }
  }
  return list;
}

function covered(names, host) {
  return names.some((name) => host === name || host.endsWith("." + name));
}

// True when the rules above send this address to the warning page (for the tests; the browser applies them).
export function picked(address, rules) {
  if (new RegExp(THIS_COMPUTER, "i").test(address)) return false;
  if (Object.values(PATTERNS).some((pattern) => new RegExp(pattern, "i").test(address))) return true;
  let host = "";
  try {
    host = new URL(address).hostname.toLowerCase();
  } catch (error) {
    return false;
  }
  return covered(rules.shorteners, host) || covered(rules.blocklist, host);
}

// A rule for this browser session only: in tab `tabId`, pages of `host` load without the warning, after the
// person chose "Continue" on it. Gone when the browser closes.
export function allowRule(id, tabId, host) {
  const name = host.includes(":") ? `\\[${escape(host)}\\]` : escape(host);
  return { id, priority: PRIORITY.allow, action: { type: "allow" },
           condition: { regexFilter: `${WEB}${USER}${name}(?::[0-9]+)?${REST}`, resourceTypes: PAGE,
                        tabIds: [tabId] } };
}

function escape(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
