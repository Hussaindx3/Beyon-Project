// Written by `python -m tools.build_extension` from backend/quality/links.py and link_blocklist.txt.
// Do not edit by hand: change the Python rules or the block list, then run the command again.
export const RULES = Object.freeze({
  "allowedSchemes": [
    "http",
    "https",
    "mailto"
  ],
  "scriptSchemes": [
    "data",
    "javascript",
    "vbscript"
  ],
  "shorteners": [
    "bit.ly",
    "buff.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "lnkd.in",
    "ow.ly",
    "rb.gy",
    "rebrand.ly",
    "s.id",
    "shorturl.at",
    "t.co",
    "t.ly",
    "tiny.cc",
    "tinyurl.com",
    "trib.al"
  ],
  "maxLength": 2000,
  "maxText": 32767,
  "blocklist": [
    "phishing-test.example",
    "testsafebrowsing.appspot.com"
  ]
});
