import { normalizeManualDomain } from "./manual-domains.js";
import { normalizeKeyword } from "./manual-keywords.js";
const $ = id => document.getElementById(id);
let busy = false;
async function send(type, id) {
    const result = await chrome.runtime.sendMessage({ type, id });
    if (!result?.ok) throw new Error(result?.error || "Filter operation failed");
    return result.filters;
}
function render(filters) {
    for (const id of ["builtin", "recommended", "others"]) $(id).replaceChildren();
    for (const filter of filters) {
        const card = document.createElement("article"), info = document.createElement("div");
        const name = document.createElement("h2"), detail = document.createElement("p");
        name.textContent = filter.name;
        detail.className = "muted";
        detail.textContent = filter.builtin ? filter.count.toLocaleString() + " domains · bundled"
            : filter.enabled ? filter.count.toLocaleString() + " domains · " +
                (filter.pending ? "Update pending" : "Updated " + new Date(filter.checkedAt).toLocaleString())
            : "Available to enable";
        info.append(name);
        if (filter.recommended) {
            const tag = document.createElement("p"); tag.className = "tag"; tag.textContent = "Recommended"; info.append(tag);
        }
        info.append(detail);
        if (filter.error) {
            const error = document.createElement("p"); error.className = "muted"; error.textContent = filter.error; info.append(error);
        }
        card.append(info);
        if (filter.enabled) {
            const on = document.createElement("span"); on.className = "on"; on.textContent = "ON · Locked"; card.append(on);
        } else {
            const button = document.createElement("button"); button.textContent = "Enable";
            button.disabled = busy;
            button.addEventListener("click", () => {
                if (confirm("Enable " + filter.name + "? It cannot be disabled in this dashboard.")) void run("lockedEnable", filter.id);
            });
            card.append(button);
        }
        $(filter.builtin ? "builtin" : filter.recommended ? "recommended" : "others").append(card);
    }
}
async function run(type, id) {
    if (busy) return;
    busy = true;
    $("refresh").disabled = true;
    document.querySelectorAll("article button").forEach(b => b.disabled = true);
    $("notice").textContent = type === "lockedStatus" ? "Loading…" : "Downloading and applying filters…";
    try {
        render(await send(type, id));
        $("notice").textContent = type === "lockedStatus" ? "" : "Filter state updated.";
    } catch (error) {
        $("notice").textContent = error.message;
        try { render(await send("lockedStatus")); } catch {}
    } finally {
        busy = false; $("refresh").disabled = false;
        document.querySelectorAll("article button").forEach(b => b.disabled = false);
    }
}
$("refresh").addEventListener("click", () => void run("lockedRefresh"));
void run("lockedStatus");

let pendingDomain = "";
async function manualSend(type, domain) {
    const result = await chrome.runtime.sendMessage({ type, domain });
    if (!result?.ok) throw new Error(result?.error || "Manual blocklist operation failed.");
    return result.domains;
}
function renderManual(domains) {
    $("manualCount").textContent = domains.length.toLocaleString();
    const list = $("manualList");
    list.replaceChildren();
    if (!domains.length) {
        const empty = document.createElement("p");
        empty.className = "muted"; empty.textContent = "No domains added yet."; list.append(empty);
    }
    for (const domain of [...domains].reverse()) {
        const row = document.createElement("article");
        const name = document.createElement("span"); name.className = "domain"; name.textContent = domain;
        const locked = document.createElement("span"); locked.className = "on"; locked.textContent = "ON · Locked";
        row.append(name, locked); list.append(row);
    }
}
function closeConfirm() {
    pendingDomain = ""; $("confirmBox").hidden = true;
}
$("manualForm").addEventListener("submit", event => {
    event.preventDefault();
    try {
        pendingDomain = normalizeManualDomain($("domainInput").value);
        $("confirmDomain").textContent = pendingDomain;
        $("confirmBox").hidden = false;
        $("manualNotice").textContent = "";
    } catch (error) { closeConfirm(); $("manualNotice").textContent = error.message; }
});
$("cancelAdd").addEventListener("click", closeConfirm);
$("domainInput").addEventListener("input", closeConfirm);
$("confirmAdd").addEventListener("click", async () => {
    if (!pendingDomain) return;
    $("confirmAdd").disabled = true;
    try {
        renderManual(await manualSend("manualAdd", pendingDomain));
        $("domainInput").value = "";
        $("manualNotice").textContent = "Domain blocked and locked.";
        closeConfirm();
    } catch (error) { $("manualNotice").textContent = error.message; }
    finally { $("confirmAdd").disabled = false; }
});
void manualSend("manualStatus").then(renderManual).catch(error => { $("manualNotice").textContent = error.message; });

let pendingKeyword = "";
async function keywordSend(type, keyword) {
    const result = await chrome.runtime.sendMessage({ type, keyword });
    if (!result?.ok) throw new Error(result?.error || "Keyword blocklist operation failed.");
    return result.keywords;
}
function renderKeywords(keywords) {
    $("keywordCount").textContent = keywords.length.toLocaleString();
    const list = $("keywordList");
    list.replaceChildren();
    if (!keywords.length) {
        const empty = document.createElement("p");
        empty.className = "muted"; empty.textContent = "No keywords added yet."; list.append(empty);
    }
    for (const keyword of [...keywords].reverse()) {
        const row = document.createElement("article");
        const name = document.createElement("span"); name.className = "domain"; name.textContent = keyword;
        const locked = document.createElement("span"); locked.className = "on"; locked.textContent = "ON · Locked";
        row.append(name, locked); list.append(row);
    }
}
function closeKeywordConfirm() {
    pendingKeyword = ""; $("keywordConfirmBox").hidden = true;
}
$("keywordForm").addEventListener("submit", event => {
    event.preventDefault();
    try {
        pendingKeyword = normalizeKeyword($("keywordInput").value);
        $("confirmKeyword").textContent = pendingKeyword;
        $("keywordConfirmBox").hidden = false;
        $("keywordNotice").textContent = "";
    } catch (error) { closeKeywordConfirm(); $("keywordNotice").textContent = error.message; }
});
$("cancelAddKeyword").addEventListener("click", closeKeywordConfirm);
$("keywordInput").addEventListener("input", closeKeywordConfirm);
$("confirmAddKeyword").addEventListener("click", async () => {
    if (!pendingKeyword) return;
    $("confirmAddKeyword").disabled = true;
    try {
        renderKeywords(await keywordSend("keywordAdd", pendingKeyword));
        $("keywordInput").value = "";
        $("keywordNotice").textContent = "Keyword blocked and locked.";
        closeKeywordConfirm();
    } catch (error) { $("keywordNotice").textContent = error.message; }
    finally { $("confirmAddKeyword").disabled = false; }
});
void keywordSend("keywordStatus").then(renderKeywords).catch(error => { $("keywordNotice").textContent = error.message; });
