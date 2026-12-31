(() => {
    if (window.self !== window.top) return;

    const STORAGE_KEY = "lockedBlockedKeywords";
    const ADMIN_STORAGE_KEY = "adminSyncedKeywords";
    const BLOCKED_URL = chrome.runtime.getURL("src/blocked.html");
    let compiled = [];
    let lastHref = "";
    let lastTitle = "";
    let blocking = false;

    function escapeRegex(value) {
        return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }

    function compileKeywords(list) {
        if (!Array.isArray(list)) return [];
        const patterns = [];
        for (const raw of list) {
            if (typeof raw !== "string") continue;
            const kw = raw.normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
            if (kw.length < 2) continue;
            const parts = kw.split(" ").map(escapeRegex);
            const body = parts.join("[\\s\\-_+.]+");
            try {
                // Match whole word/phrase boundaries across Latin and Unicode scripts.
                patterns.push(new RegExp(`(^|[^\\p{L}\\p{N}])${body}($|[^\\p{L}\\p{N}])`, "iu"));
            } catch {
                // Fallback if regex compilation fails for any reason.
            }
        }
        return patterns;
    }

    function safeDecode(text) {
        if (!text) return "";
        let value = String(text);
        for (let i = 0; i < 2; i++) {
            try {
                const decoded = decodeURIComponent(value.replace(/\+/g, " "));
                if (decoded === value) break;
                value = decoded;
            } catch {
                break;
            }
        }
        return value.normalize("NFKC").toLowerCase();
    }

    function matchesAny(text) {
        if (!text || !compiled.length) return false;
        for (let i = 0; i < compiled.length; i++) {
            if (compiled[i].test(text)) return true;
        }
        return false;
    }

    function blockNow() {
        if (blocking) return;
        blocking = true;
        try {
            if (document.documentElement) {
                document.documentElement.style.setProperty("visibility", "hidden", "important");
            }
            window.stop?.();
        } catch {}
        window.location.replace(BLOCKED_URL);
    }

    function getUrlText() {
        const href = window.location.href || "";
        if (!/^https?:/i.test(href)) return "";
        try {
            const url = new URL(href);
            const pieces = [url.hostname, url.pathname, url.search, url.hash];
            for (const [k, v] of url.searchParams.entries()) {
                pieces.push(k, v);
            }
            return safeDecode(pieces.join(" "));
        } catch {
            return safeDecode(href);
        }
    }

    function getMetaText() {
        const parts = [];
        if (document.title) parts.push(document.title);
        const selectors = [
            'meta[name="description"]',
            'meta[name="keywords"]',
            'meta[property="og:title"]',
            'meta[property="og:description"]',
            'meta[name="twitter:title"]',
            'meta[name="twitter:description"]',
        ];
        for (const selector of selectors) {
            const el = document.querySelector(selector);
            const content = el?.getAttribute("content");
            if (content) parts.push(content);
        }
        return parts.join(" ").normalize("NFKC").toLowerCase();
    }

    function checkCurrentPage(forceMeta = false) {
        if (blocking || !compiled.length) return;
        const href = window.location.href || "";
        if (href !== lastHref) {
            lastHref = href;
            if (matchesAny(getUrlText())) {
                blockNow();
                return;
            }
        }
        const title = document.title || "";
        if (forceMeta || title !== lastTitle) {
            lastTitle = title;
            if (matchesAny(getMetaText())) {
                blockNow();
            }
        }
    }

    function watchSpaNavigation() {
        const onChange = () => checkCurrentPage(false);
        window.addEventListener("popstate", onChange, true);
        window.addEventListener("hashchange", onChange, true);

        const wrapHistory = (method) => {
            const original = history[method];
            if (typeof original !== "function") return;
            history[method] = function (...args) {
                const result = original.apply(this, args);
                setTimeout(onChange, 0);
                return result;
            };
        };
        wrapHistory("pushState");
        wrapHistory("replaceState");

        const observeTitle = () => {
            const target = document.head || document.documentElement;
            if (!target) return;
            const observer = new MutationObserver(() => checkCurrentPage(false));
            observer.observe(target, { childList: true, subtree: true, characterData: true });
        };

        if (document.readyState === "loading") {
            document.addEventListener("DOMContentLoaded", () => {
                checkCurrentPage(true);
                observeTitle();
            }, { once: true });
        } else {
            checkCurrentPage(true);
            observeTitle();
        }

        // Light fallback check for SPAs that rewrite titles or URLs without events.
        setInterval(() => checkCurrentPage(false), 1200);
    }

    function reloadKeywords() {
        chrome.storage.local.get([STORAGE_KEY, ADMIN_STORAGE_KEY], (data) => {
            const localList = Array.isArray(data?.[STORAGE_KEY]) ? data[STORAGE_KEY] : [];
            const adminList = Array.isArray(data?.[ADMIN_STORAGE_KEY]) ? data[ADMIN_STORAGE_KEY] : [];
            compiled = compileKeywords([...localList, ...adminList]);
            lastHref = "";
            lastTitle = "";
            if (compiled.length) {
                checkCurrentPage(true);
            }
        });
    }

    reloadKeywords();

    chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName !== "local") return;
        if (!changes[STORAGE_KEY] && !changes[ADMIN_STORAGE_KEY]) return;
        reloadKeywords();
    });

    watchSpaNavigation();
})();
