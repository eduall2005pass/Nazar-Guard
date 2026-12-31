import { normalizeManualDomain, manualRules, MANUAL_FIRST_ID, MANUAL_MAX } from "./manual-domains.js";
const KEY = "manualBlockedDomains";
let queue = Promise.resolve();
function serial(task) {
    const result = queue.then(task);
    queue = result.catch(() => {});
    return result;
}
async function read() { return (await chrome.storage.local.get(KEY))[KEY] || []; }
async function apply(domains) {
    const rules = manualRules(domains);
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.filter(r => r.id >= MANUAL_FIRST_ID && r.id < MANUAL_FIRST_ID + 1000).map(r => r.id);
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: rules });
}
// Reconcile persisted entries after a browser or service-worker restart.
void serial(async () => { const domains = await read(); if (domains.length) await apply(domains); }).catch(console.error);

chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== chrome.runtime.id || sender.url?.split("#")[0] !== chrome.runtime.getURL("src/locked-filters.html")) return;
    if (!["manualStatus", "manualAdd"].includes(message.type)) return;
    const task = serial(async () => {
        const domains = await read();
        if (message.type === "manualAdd") {
            const domain = normalizeManualDomain(message.domain);
            if (domains.includes(domain)) throw new Error("This domain is already blocked.");
            if (domains.length >= MANUAL_MAX) throw new Error("Manual blocklist limit reached.");
            const next = [...domains, domain];
            // Persist first so an interrupted update can be recovered at startup.
            await chrome.storage.local.set({ [KEY]: next });
            try { await apply(next); }
            catch (error) {
                await chrome.storage.local.set({ [KEY]: domains });
                throw error;
            }
            return next;
        }
        return domains;
    });
    task.then(domains => respond({ ok: true, domains }),
        error => respond({ ok: false, error: String(error.message || error) }));
    return true;
});
