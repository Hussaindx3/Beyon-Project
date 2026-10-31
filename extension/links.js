// The link check of backend/quality/links.py, in the browser (DC-49). Judged on the text of the address alone:
// nothing is fetched, looked up or sent anywhere. The lists come from rules.js, which is written from the Python
// rules (python -m tools.build_extension); tests/test_browser_guard.py checks that both give the same verdicts.
//
//   BLOCK  a scheme other than https, http or mailto (file:, javascript:, data:, ms-msdt: ...); a network share;
//          a name on the block list
//   WARN   http (not encrypted); an IP address instead of a name; a look-alike name (xn--, other alphabets);
//          a user name before "@"; a link shortener; an unusual port; a very long link; a link that cannot be read
//   ALLOW  everything else

import { RULES } from "./rules.js";

const ALLOWED = new Set(RULES.allowedSchemes);
const SCRIPT = new Set(RULES.scriptSchemes);
const SHORTENERS = RULES.shorteners;
const INVISIBLE = /[\t\n\r]/g;
const EDGE = /^[\u0000-\u0020\u007f]+|[\u0000-\u0020\u007f]+$/g;   // control characters and spaces at either end

function reason(code, severity, message) {
  return { code, severity, message };
}

function covers(names, host) {
  return names.some((name) => host === name || host.endsWith("." + name));
}

// An IP address in any form a browser accepts. A browser has already turned 2130706433 or 0x7f.1 into
// 127.0.0.1 by the time it asks; a link typed in a check is read here the same way Python reads it.
export function numericAddress(host) {
  if (host.includes(":")) return true;                                   // IPv6 (brackets already removed)
  const parts = host.split(".");
  return parts.length > 0 && parts.length <= 4 && parts.some((p) => p !== "") &&
         parts.every((p) => p === "" || /^(0x[0-9a-f]+|\d+)$/.test(p));
}

// The link as a browser reads it: tabs and line breaks removed, "\" read as "/".
export function clean(link) {
  return String(link).slice(0, RULES.maxText).replace(INVISIBLE, "").replace(EDGE, "").replace(/\\/g, "/");
}

// The address with its user name and password replaced, for showing to people.
export function shown(link) {
  return String(link).replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#]*@/i, "$1***@");
}

// The name a link points to, read leniently (for schemes that are blocked anyway): after "//", without the
// user name and the port.
function looseHost(text) {
  const found = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(text);
  if (!found) return "";
  let host = found[1].replace(/^.*@/, "").toLowerCase();
  host = host.startsWith("[") ? host.slice(1, host.indexOf("]") + 1 || undefined) : host.replace(/:.*$/, "");
  return host.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

// A web address read the way a browser reads it (new URL throws when it cannot be read).
function webParts(text) {
  const url = new URL(text);
  let host = url.hostname.toLowerCase().replace(/\.+$/, "");
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  return { host, port: url.port, userinfo: /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i.test(text) };
}

export function checkLink(link, blocklist = RULES.blocklist) {
  const original = String(link);
  let text = clean(original);
  const reasons = [];
  const add = (code, severity, message) => reasons.push(reason(code, severity, message));
  const result = (verdict, host) => ({ verdict, host, reasons });

  if (text.startsWith("//")) {                                           // \\server\share or //server/share
    const share = text.slice(2).split("/", 1)[0].toLowerCase();
    add("network_share", "block", `link to a network share on ${share || "another computer"}: opening it can ` +
        "send the Windows sign-in hash to that computer");
    return result("BLOCK", share);
  }
  if (text.toLowerCase().startsWith("www.")) text = "https://" + text;   // the name is judged, not the missing https

  const written = /^([a-z][a-z0-9+.-]*):/i.exec(text);
  if (!written) {
    add("unreadable", "warn", "not a complete link (no https:// at the start)");
    return result("WARN", "");
  }
  const scheme = written[1].toLowerCase();
  if (scheme === "file") {
    const host = looseHost(text);
    if (host && host !== "localhost") {
      add("network_share", "block", `link to a network share on ${host}: opening it can send the Windows ` +
          "sign-in hash to that computer");
    } else {
      add("local_file", "block", "opens a file on the computer itself (file:)");
    }
    return result("BLOCK", host);
  }
  if (scheme === "smb") {
    const host = looseHost(text);
    add("network_share", "block", `link to a network share on ${host || "another computer"}: opening it can ` +
        "send the Windows sign-in hash to that computer");
    return result("BLOCK", host);
  }
  if (!ALLOWED.has(scheme)) {
    let why = "only https, http and mailto links are allowed";
    if (SCRIPT.has(scheme)) why = "it runs code instead of opening a web page";
    else if (scheme.startsWith("ms-") || scheme.endsWith("-ms")) why = "it starts a Windows program instead of opening a web page";
    add("dangerous_scheme", "block", `'${scheme}:' link: ${why}`);
    return result("BLOCK", looseHost(text));
  }
  if (scheme === "mailto") return result("ALLOW", "");

  let parts;
  try {
    parts = webParts(text);
  } catch (error) {
    add("unreadable", "warn", "cannot be read as a link");
    return result("WARN", "");
  }
  const { host, port } = parts;
  if (!host) {
    add("unreadable", "warn", "a web link without a name");
    return result("WARN", "");
  }
  if (covers(blocklist, host)) add("blocklisted", "block", `${host} is on the block list`);
  if (scheme === "http") add("not_encrypted", "warn", "http: not encrypted, anyone on the network can read or change it");
  if (parts.userinfo) add("user_before_at", "warn", `has a user name before '@': it really goes to ${host}`);
  if (numericAddress(host)) {
    add("ip_address", "warn", `an IP address (${host}) instead of a name`);
  } else if (!/^[\x00-\x7f]*$/.test(host) || host.split(".").some((label) => label.startsWith("xn--"))) {
    add("look_alike", "warn", "the name uses letters from another alphabet (a look-alike name)");
  }
  if (covers(SHORTENERS, host)) add("shortener", "warn", `a link shortener (${host}) hides the real address`);
  if (port !== "" && port !== "80" && port !== "443") add("unusual_port", "warn", `an unusual port (${port})`);
  if (original.length > RULES.maxLength) {
    add("very_long", "warn", `a very long link (${original.length.toLocaleString("en-US")} characters)`);
  }
  const verdict = reasons.some((r) => r.severity === "block") ? "BLOCK" : reasons.length ? "WARN" : "ALLOW";
  return result(verdict, host);
}
