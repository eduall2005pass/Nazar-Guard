function applyBlurryStart(node) {
    node.classList.add("hb-pending");
}

function removeBlurryStart(node) {
    node.classList.remove("hb-pending");
}

export { applyBlurryStart, removeBlurryStart };
