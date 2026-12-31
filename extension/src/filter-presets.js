export const BUILTIN_ID = "builtin";
export const FILTERS = Object.freeze([
    { id: BUILTIN_ID, name: "Bundled adult blocklist", builtin: true },
    {
        id: "hagezi",
        name: "HaGeZi NSFW",
        recommended: true,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/nsfw-onlydomains.txt",
        fallbackUrls: [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/nsfw.txt",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt"
        ]
    },
    { id: "oisd_nsfw", name: "OISD NSFW", recommended: true, url: "https://nsfw.oisd.nl/domainswild" },
    { id: "oisd_small", name: "OISD NSFW Small", url: "https://nsfw-small.oisd.nl/domainswild" },
    { id: "stevenblack", name: "StevenBlack Porn Hosts", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts" },
    { id: "blp_porn", name: "Block List Project · Porn", url: "https://blocklistproject.github.io/Lists/porn.txt" },
    { id: "blp_gambling", name: "Block List Project · Gambling", url: "https://blocklistproject.github.io/Lists/gambling.txt" },
    { id: "blp_abuse", name: "Block List Project · Abuse", url: "https://blocklistproject.github.io/Lists/abuse.txt" },
    { id: "oisd_big", name: "OISD Big", url: "https://big.oisd.nl/domainswild" }
]);
export const INTERVAL_MS = 8 * 60 * 60 * 1000;
export const RESOURCE_TYPES = ["main_frame", "sub_frame", "stylesheet", "script", "image", "font",
    "object", "xmlhttprequest", "ping", "csp_report", "media", "websocket", "other"];
