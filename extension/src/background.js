import "./locked-updater.js";
import "./manual-blocklist.js";
import "./keyword-blocklist.js";
import "./native-sync.js";
const offscreenUrl = chrome.runtime.getURL("src/offscreen.html");
let creatingDocument;

async function ensureOffscreenDocument() {
    if (creatingDocument) return creatingDocument;
    creatingDocument = (async () => {
        const clientsList = await clients.matchAll({ includeUncontrolled: true });
        if (clientsList.some((client) => client.url === offscreenUrl)) return;
        await chrome.offscreen.createDocument({
            url: "src/offscreen.html",
            reasons: ["DOM_PARSER"],
            justification: "Run local media detection",
        });
    })();
    try {
        await creatingDocument;
    } finally {
        creatingDocument = undefined;
    }
}

ensureOffscreenDocument().catch(console.error);

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.type === "reloadExtension") {
        (async () => {
            await chrome.offscreen.closeDocument();
            await ensureOffscreenDocument();
        })().catch(console.error);
    }
});
