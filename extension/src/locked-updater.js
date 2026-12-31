import { BUILTIN_ID, FILTERS, INTERVAL_MS } from "./filter-presets.js";
import { createParser, groupedRules } from "./filter-parser.js";
const KEY = "lockedFilterState", ALARM = "lockedFilterUpdates";
const RULES_VERSION = 2;
let queue = Promise.resolve();
function serial(task) {
    const result = queue.then(task);
    queue = result.catch(() => {});
    return result;
}
async function read() { return (await chrome.storage.local.get(KEY))[KEY] || {}; }
async function write(state) { await chrome.storage.local.set({ [KEY]: state }); }
function slot(id) {
    const index = FILTERS.findIndex(f => f.id === id && !f.builtin);
    if (index < 1) throw new Error("Unknown filter");
    return index * 100000;
}
async function downloadFromUrl(url, old) {
    const headers = {};
    const sameSource = !old?.sourceUrl || old.sourceUrl === url;
    if (sameSource && old?.etag && !old.pending && old.rulesVersion === RULES_VERSION) headers["If-None-Match"] = old.etag;
    if (sameSource && old?.modified && !old.pending && old.rulesVersion === RULES_VERSION) headers["If-Modified-Since"] = old.modified;
    const response = await fetch(url, { headers, cache: "no-store", signal: AbortSignal.timeout(120000) });
    if (response.url && new URL(response.url).protocol !== "https:") throw new Error("Insecure redirect");
    if (response.status === 304 && old?.enabled && !old.pending) return { unchanged: true };
    if (!response.ok) throw new Error("HTTP " + response.status);
    if ((response.headers.get("content-type") || "").includes("text/html")) throw new Error("Expected a text filter list");
    const parser = createParser(), reader = response.body.getReader(), decoder = new TextDecoder();
    let bytes = 0, partial = "";
    while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > 128 * 1024 * 1024) { await reader.cancel(); throw new Error("List exceeds 128 MB"); }
        const lines = (partial + decoder.decode(value, { stream: true })).split("\n");
        partial = lines.pop();
        if (partial.length > 8192) { await reader.cancel(); throw new Error("Invalid filter line"); }
        for (const line of lines) parser.add(line);
        if (parser.size() > 5000000) { await reader.cancel(); throw new Error("List exceeds 5 million domains"); }
    }
    parser.add(partial + decoder.decode());
    const parsed = parser.result();
    if (!parsed.blocks.length) throw new Error("No supported domain rules");
    if (parsed.allows.length > 1000) throw new Error("Too many domain exceptions");
    return { parsed, sourceUrl: url, etag: response.headers.get("etag") || "", modified: response.headers.get("last-modified") || "" };
}
async function download(filter, old) {
    const urls = [filter.url, ...(Array.isArray(filter.fallbackUrls) ? filter.fallbackUrls : [])];
    let lastError;
    for (const url of urls) {
        try { return await downloadFromUrl(url, old); }
        catch (error) { lastError = error; }
    }
    throw lastError || new Error("Download failed");
}
async function updateOne(id, enable = false) {
    const filter = FILTERS.find(f => f.id === id && !f.builtin);
    if (!filter) throw new Error("Unknown filter");
    const state = await read(), old = state[id] || {};
    if (!enable && !old.enabled) throw new Error("Filter is not enabled");
    const first = slot(id);
    try {
        const result = await download(filter, old);
        if (result.unchanged) {
            state[id] = { ...old, checkedAt: Date.now(), error: "" };
            await write(state); return;
        }
        const rules = groupedRules(result.parsed, first, 1);
        // Journal the rule range so a restart can safely replace a partial update.
        const removeCount = Math.max(old.ruleCount || 0, old.pendingCount || 0, rules.length);
        state[id] = { ...old, enabled: true, pendingCount: removeCount, pending: true, error: "" };
        await write(state);
        try {
            await chrome.declarativeNetRequest.updateDynamicRules({
                removeRuleIds: Array.from({ length: removeCount }, (_, i) => first + i),
                addRules: rules
            });
        } catch (error) {
            state[id] = { ...old, checkedAt: Date.now(), error: String(error.message || error) };
            await write(state); throw error;
        }
        state[id] = { enabled: true, count: result.parsed.blocks.length, skipped: result.parsed.skipped,
            ruleCount: rules.length, rulesVersion: RULES_VERSION, checkedAt: Date.now(), updatedAt: Date.now(),
            sourceUrl: result.sourceUrl || filter.url, etag: result.etag, modified: result.modified, error: "", pending: false };
        await write(state);
    } catch (error) {
        const latest = await read();
        latest[id] = { ...latest[id], checkedAt: Date.now(), error: String(error.message || error) };
        await write(latest);
        throw error;
    }
}
async function status() {
    const state = await read();
    const response = await fetch(chrome.runtime.getURL("src/filters/builtin-stats.json"));
    const builtin = await response.json();
    return FILTERS.map(f => f.id === BUILTIN_ID
        ? { ...f, enabled: true, count: builtin.count }
        : { ...f, enabled: Boolean(state[f.id]?.enabled), count: state[f.id]?.count || 0,
            checkedAt: state[f.id]?.checkedAt || 0, pending: Boolean(state[f.id]?.pending),
            error: state[f.id]?.error || "" });
}
async function refreshDue(all = false) {
    const state = await read(), errors = [];
    for (const filter of FILTERS) {
        const entry = state[filter.id];
        if (filter.builtin || !entry?.enabled) continue;
        const needsMigration = entry.rulesVersion !== RULES_VERSION;
        if (!all && Date.now() - (entry.checkedAt || 0) < (entry.pending || needsMigration ? 60000 : INTERVAL_MS)) continue;
        try { await updateOne(filter.id); } catch (error) { errors.push(filter.name + ": " + error.message); }
    }
    return errors;
}
async function initialize() {
    if (!await chrome.alarms.get(ALARM)) await chrome.alarms.create(ALARM, { periodInMinutes: 480 });
    await refreshDue();
}
void serial(initialize).catch(console.error);
chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === ALARM) void serial(() => refreshDue()).catch(console.error);
});
chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== chrome.runtime.id || sender.url?.split("#")[0] !== chrome.runtime.getURL("src/locked-filters.html")) return;
    if (!["lockedStatus", "lockedEnable", "lockedRefresh"].includes(message.type)) return;
    const task = message.type === "lockedStatus" ? status() : serial(async () => {
        if (message.type === "lockedEnable") {
            const state = await read();
            if (!state[message.id]?.enabled) await updateOne(message.id, true);
        } else {
            const errors = await refreshDue(true);
            if (errors.length) throw new Error(errors.join("\n"));
        }
        return status();
    });
    task.then(result => respond({ ok: true, filters: result }),
        error => respond({ ok: false, error: String(error.message || error) }));
    return true;
});
