import { isImageTooSmall, processNode } from "./helpers.js";
import { applyBlurryStart } from "./style.js";
import { processImage, processVideo } from "./processing2.js";
import { STATUSES } from "../constants.js";
import { clearMask } from "./mask.js";

function attachObserversListener() {
    document.addEventListener("settingsLoaded", () => {
        const observer = new MutationObserver((mutations) => {
            for (const mutation of mutations) {
                if (mutation.type === "childList") {
                    mutation.addedNodes.forEach((node) => processNode(node, observeNode));
                    mutation.removedNodes.forEach((node) => {
                        if (node.isConnected) return;
                        if (node.tagName === "IMG" || node.tagName === "VIDEO") clearMask(node);
                        node.querySelectorAll?.("img, video").forEach(clearMask);
                    });
                } else {
                    const node = mutation.target;
                    if (node.tagName === "SOURCE") {
                        const video = node.closest("video");
                        if (video) observeNode(video, true);
                    } else {
                        observeNode(node, true);
                    }
                }
            }
        });
        observer.observe(document, {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: ["src", "srcset"],
        });
        document.addEventListener("load", (event) => {
            if (event.target?.tagName === "IMG" &&
                event.target.currentSrc !== event.target.dataset.HBsource) {
                observeNode(event.target, true);
            }
        }, true);
        processNode(document, observeNode);
    });
}

function observeNode(node, changed = false) {
    if (node.tagName !== "IMG" && node.tagName !== "VIDEO") return;
    if (!changed && node.dataset.HBstatus) return;
    const video = node.tagName === "VIDEO";
    if (!video && node.complete && isImageTooSmall(node) && node.naturalHeight) return;
    const source = node.currentSrc || node.src;
    if (!source && !(video && node.querySelector("source[src]"))) return;

    clearMask(node);
    if (!video) node.dataset.HBsource = source;
    applyBlurryStart(node);
    if (!video && source.startsWith("blob:") && !node.complete) return;
    node.dataset.HBstatus = STATUSES.OBSERVED;
    if (video) processVideo(node);
    else processImage(node, STATUSES);
}

export { attachObserversListener };
