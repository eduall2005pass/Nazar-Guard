import { RESOURCE_TYPES } from "./filter-presets.js";

const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// Avoid blocking widely shared root domains in the bundled community list.
const PROTECTED = new Set(["google.com", "youtube.com", "youtu.be", "googleapis.com", "gstatic.com",
    "android.com", "gmail.com", "drive.google.com", "docs.google.com", "github.com", "github.io",
    "gitlab.com", "cloudflare.com", "pages.dev", "tumblr.com", "blogspot.com", "wordpress.com",
    "medium.com", "facebook.com", "instagram.com", "whatsapp.com", "twitter.com", "x.com",
    "reddit.com", "telegram.org", "t.me", "wikipedia.org", "wikimedia.org"]);
export function createParser() {
    const blocks = new Set(), allows = new Set();
    let skipped = 0;
    function add(raw) {
        let line = raw;
        line = line.trim().toLowerCase();
        if (!line || /^[!#;\[]/.test(line) || line.startsWith("//")) return;
        const exception = line.startsWith("@@");
        if (exception) line = line.slice(2);
        line = line.split("#", 1)[0].trim();
        const hosts = /^(?:0\.0\.0\.0|127\.0\.0\.1|::)\s+([^\s]+)/.exec(line);
        const ad = /^\|\|([a-z0-9.-]+)\^$/.exec(line);
        let domain = hosts?.[1] || ad?.[1] || (/^[a-z0-9.*-]+$/.test(line) ? line.replace(/^\*\./, "") : "");
        domain = domain.replace(/\.$/, "");
        if (!HOST.test(domain) || /^\d+(\.\d+){3}$/.test(domain) || PROTECTED.has(domain)) { skipped++; return; }
        (exception ? allows : blocks).add(domain);
    }
    return { add, size: () => blocks.size + allows.size,
        result: () => ({ blocks: [...blocks], allows: [...allows], skipped }) };
}
export function parseDomains(text) {
    const parser = createParser();
    for (const line of text.split(/\r?\n/)) parser.add(line);
    return parser.result();
}
export function groupedRules(parsed, firstId = 1, priority = 1) {
    const rules = [];
    for (let i = 0; i < parsed.blocks.length; i += 1000) {
        const base = { urlFilter: "|http", requestDomains: parsed.blocks.slice(i, i + 1000) };
        if (parsed.allows.length) base.excludedRequestDomains = parsed.allows;
        rules.push({ id: firstId + rules.length, priority,
            action: { type: "redirect", redirect: { extensionPath: "/src/blocked.html" } },
            condition: { ...base, resourceTypes: ["main_frame"] } });
        rules.push({ id: firstId + rules.length, priority, action: { type: "block" },
            condition: { ...base, resourceTypes: RESOURCE_TYPES.filter(t => t !== "main_frame") } });
    }
    return rules;
}
