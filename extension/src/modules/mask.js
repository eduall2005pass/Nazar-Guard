const SVG_NS = "http://www.w3.org/2000/svg";
const masks = new WeakMap();
const previousFilters = new WeakMap();
const signatures = new WeakMap();
let nextId = 0;

function clearMask(node) {
    const mask = masks.get(node);
    if (mask) {
        const previous = previousFilters.get(node);
        if (previous?.value) node.style.setProperty("filter", previous.value, previous.priority);
        else node.style.removeProperty("filter");
        mask.remove();
        masks.delete(node);
        previousFilters.delete(node);
    }
    signatures.delete(node);
    node.classList.remove("hb-blur");
}

function applyMask(node, result) {
    const signature = JSON.stringify(result?.regions ?? null);
    if (signatures.get(node) === signature && node.classList.contains("hb-blur")) return;
    if (signatures.get(node) === signature && masks.has(node)) return;
    clearMask(node);
    signatures.set(node, signature);
    const regions = result?.regions;
    if (!Array.isArray(regions) || !regions.length) {
        node.classList.add("hb-blur");
        return;
    }
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("width", "0");
    svg.setAttribute("height", "0");
    svg.style.cssText = "position:absolute;pointer-events:none";
    const filter = document.createElementNS(SVG_NS, "filter");
    const id = "hb-region-" + ++nextId;
    filter.id = id;
    filter.setAttribute("x", "0");
    filter.setAttribute("y", "0");
    filter.setAttribute("width", "1");
    filter.setAttribute("height", "1");
    filter.setAttribute("primitiveUnits", "objectBoundingBox");
    const merge = document.createElementNS(SVG_NS, "feMerge");
    const source = document.createElementNS(SVG_NS, "feMergeNode");
    source.setAttribute("in", "SourceGraphic");
    merge.appendChild(source);
    regions.forEach(([x, y, width, height], index) => {
        const blur = document.createElementNS(SVG_NS, "feGaussianBlur");
        const left = Math.max(0, x - width * 0.1);
        const top = Math.max(0, y - height * 0.1);
        blur.setAttribute("in", "SourceGraphic");
        blur.setAttribute("stdDeviation", "0.06");
        blur.setAttribute("edgeMode", "duplicate");
        blur.setAttribute("x", String(left));
        blur.setAttribute("y", String(top));
        blur.setAttribute("width", String(Math.min(1, x + width * 1.1) - left));
        blur.setAttribute("height", String(Math.min(1, y + height * 1.1) - top));
        blur.setAttribute("result", "region" + index);
        filter.appendChild(blur);
        const item = document.createElementNS(SVG_NS, "feMergeNode");
        item.setAttribute("in", "region" + index);
        merge.appendChild(item);
    });
    filter.appendChild(merge);
    svg.appendChild(filter);
    (document.body || document.documentElement).appendChild(svg);
    masks.set(node, svg);
    previousFilters.set(node, {
        value: node.style.getPropertyValue("filter"),
        priority: node.style.getPropertyPriority("filter"),
    });
    const reference = document.URL.split("#")[0] + "#" + id;
    node.style.setProperty("filter", `url(${JSON.stringify(reference)})`, "important");
}

export { applyMask, clearMask };
