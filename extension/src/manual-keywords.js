export const KEYWORD_STORAGE_KEY = "lockedBlockedKeywords";
export const KEYWORD_MAX = 2000;

export function normalizeKeyword(input) {
    const raw = String(input ?? "").normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
    if (!raw) throw new Error("Enter a keyword or phrase.");
    if (raw.length < 2) throw new Error("Keyword must be at least 2 characters.");
    if (raw.length > 100) throw new Error("Keyword must be 100 characters or fewer.");
    if (/[\u0000-\u001f\u007f]/.test(raw)) throw new Error("Keyword contains invalid control characters.");
    if (!/[\p{L}\p{N}]/u.test(raw)) throw new Error("Keyword must contain letters or numbers.");
    return raw;
}
