import { normalizeKeyword, KEYWORD_STORAGE_KEY, KEYWORD_MAX } from "./manual-keywords.js";

let queue = Promise.resolve();
function serial(task) {
    const result = queue.then(task);
    queue = result.catch(() => {});
    return result;
}

async function read() {
    const stored = (await chrome.storage.local.get(KEYWORD_STORAGE_KEY))[KEYWORD_STORAGE_KEY];
    return Array.isArray(stored) ? stored : [];
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (
        sender.id !== chrome.runtime.id ||
        sender.url?.split("#")[0] !== chrome.runtime.getURL("src/locked-filters.html")
    ) {
        return;
    }
    if (!["keywordStatus", "keywordAdd"].includes(message.type)) return;

    const task = serial(async () => {
        const keywords = await read();
        if (message.type === "keywordAdd") {
            const keyword = normalizeKeyword(message.keyword);
            if (keywords.includes(keyword)) throw new Error("This keyword is already blocked.");
            if (keywords.length >= KEYWORD_MAX) throw new Error("Keyword blocklist limit reached.");
            const next = [...keywords, keyword];
            await chrome.storage.local.set({ [KEYWORD_STORAGE_KEY]: next });
            return next;
        }
        return keywords;
    });

    task.then(
        (keywords) => respond({ ok: true, keywords }),
        (error) => respond({ ok: false, error: String(error.message || error) })
    );
    return true;
});
