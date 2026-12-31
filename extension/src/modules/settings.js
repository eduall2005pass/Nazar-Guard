import { FIXED_SETTINGS } from "../constants.js";
import { emitEvent } from "./helpers.js";

// Runtime settings always come from the bundled policy. Old synced settings
// and messages from older versions cannot override it.
class Settings {
    shouldDetectMale() { return FIXED_SETTINGS.blurMale; }
    shouldDetectFemale() { return FIXED_SETTINGS.blurFemale; }
    shouldDetectGender() { return this.shouldDetectMale() || this.shouldDetectFemale(); }
    shouldDetectImages() { return FIXED_SETTINGS.blurImages; }
    shouldDetectVideos() { return FIXED_SETTINGS.blurVideos; }
    shouldBlurImages() { return this.shouldDetectImages(); }
    shouldBlurVideos() { return this.shouldDetectVideos(); }
    shouldUnblurImages() { return FIXED_SETTINGS.unblurImages; }
    shouldUnblurVideos() { return FIXED_SETTINGS.unblurVideos; }
    shouldDetect() { return FIXED_SETTINGS.status && (this.shouldDetectImages() || this.shouldDetectVideos()); }
    isBlurryStartMode() { return FIXED_SETTINGS.blurryStartMode; }
    getBlurAmount() { return FIXED_SETTINGS.blurAmount; }
    getStrictness() { return FIXED_SETTINGS.strictness; }
    isGray() { return FIXED_SETTINGS.gray; }
    getSettings() { return FIXED_SETTINGS; }

    static async init() {
        const settings = new Settings();
        if (typeof document !== "undefined") emitEvent("settingsLoaded", settings);
        return settings;
    }
}

export default Settings;
