export const FIXED_SETTINGS = Object.freeze({
    status: true,
    blurryStartMode: true,
    blurMode: "specific",
    solidColor: "#000000",
    hideVideoDetectionToggle: true,
    blurAmount: 20,
    blurImages: true,
    blurVideos: true,
    blurMale: false,
    blurFemale: true,
    unblurImages: false,
    unblurVideos: false,
    gray: true,
    strictness: 1,
});

export const DEFAULT_SETTINGS = FIXED_SETTINGS;

export const STATUSES = {
    // the numbers are there to make it easier to sort
    ERROR: "-1ERROR",
    OBSERVED: "0OBSERVED",
    QUEUED: "1QUEUED",
    LOADING: "2LOADING",
    LOADED: "3LOADED",
    PROCESSING: "4PROCESSING",
    PROCESSED: "5PROCESSED",
};
