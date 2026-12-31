const HOST_NAME = "com.nazarguard.host";
const SYNC_ALARM = "nazarGuardNativeSync";
const ADMIN_KEYWORDS_KEY = "adminSyncedKeywords";
const SERVICE_STATUS_KEY = "windowsServiceStatus";

function sendNative(action) {
    return new Promise((resolve) => {
        if (!chrome.runtime?.sendNativeMessage) {
            resolve(null);
            return;
        }
        try {
            chrome.runtime.sendNativeMessage(HOST_NAME, { action }, (response) => {
                if (chrome.runtime.lastError || !response?.ok) {
                    resolve(null);
                    return;
                }
                resolve(response);
            });
        } catch {
            resolve(null);
        }
    });
}

async function syncFromWindowsService() {
    const status = await sendNative("get_status");
    if (!status) {
        await chrome.storage.local.set({
            [SERVICE_STATUS_KEY]: {
                connected: false,
                checkedAt: Date.now(),
            },
        });
        return;
    }

    const kwResponse = await sendNative("get_keywords");
    const keywords = Array.isArray(kwResponse?.keywords) ? kwResponse.keywords : [];

    await chrome.storage.local.set({
        [ADMIN_KEYWORDS_KEY]: keywords,
        [SERVICE_STATUS_KEY]: {
            connected: Boolean(status.available),
            serviceVersion: status.service_version || "",
            lastReconcileUtc: status.last_reconcile_utc || "",
            managedHostsDomains: Number(status.managed_hosts_domains || 0),
            keywordCount: keywords.length,
            readOnly: true,
            checkedAt: Date.now(),
        },
    });
}

chrome.runtime.onInstalled?.addListener(() => {
    void syncFromWindowsService();
});

chrome.alarms.get(SYNC_ALARM, (existing) => {
    if (!existing) {
        chrome.alarms.create(SYNC_ALARM, { periodInMinutes: 5 });
    }
});

chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === SYNC_ALARM) {
        void syncFromWindowsService();
    }
});

void syncFromWindowsService();
