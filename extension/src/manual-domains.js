import { RESOURCE_TYPES } from "./filter-presets.js";

export const MANUAL_FIRST_ID = 2000000;
export const MANUAL_MAX = 10000;

// A manual entry covers the hostname and its subdomains, across all paths.
export function normalizeManualDomain(input) {
    const raw = String(input ?? "").trim();
    if (!raw || raw.length > 2048 || /\s|\*/.test(raw)) throw new Error("Enter a website domain or HTTP(S) URL.");
    let url;
    try { url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(raw) ? raw : "https://" + raw); }
    catch { throw new Error("Enter a valid website domain or HTTP(S) URL."); }
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password)
        throw new Error("Only HTTP(S) websites without credentials are supported.");
    const host = url.hostname.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
    const valid = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    if (host !== "localhost" && !valid.test(host)) throw new Error("Enter a valid domain name or IPv4 address.");
    return host;
}

export function manualRules(domains) {
    const rules = [];
    for (let i = 0; i < domains.length; i += 1000) {
        const requestDomains = domains.slice(i, i + 1000);
        rules.push({ id: MANUAL_FIRST_ID + rules.length, priority: 10000,
            action: { type: "redirect", redirect: { extensionPath: "/src/blocked.html" } },
            condition: { urlFilter: "|http", requestDomains, resourceTypes: ["main_frame"] } });
        rules.push({ id: MANUAL_FIRST_ID + rules.length, priority: 10000, action: { type: "block" },
            condition: { urlFilter: "|http", requestDomains, resourceTypes: RESOURCE_TYPES.filter(t => t !== "main_frame") } });
    }
    return rules;
}
