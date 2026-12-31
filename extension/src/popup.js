import { FIXED_SETTINGS } from "./constants.js";

document.querySelectorAll("[data-setting]").forEach((input) => {
    input.checked = Boolean(FIXED_SETTINGS[input.dataset.setting]);
});

chrome.storage?.local?.get("windowsServiceStatus", (data) => {
    const el = document.getElementById("serviceSync");
    if (!el) return;
    const st = data?.windowsServiceStatus;
    if (st?.connected) {
        el.textContent = `Windows service: Connected (${st.managedHostsDomains || 0} domains, ${st.keywordCount || 0} keywords)`;
    } else {
        el.textContent = "Windows service: Standalone mode";
    }
});
