import {
    containsNsfw,
    getGenderFaceRegions,
    NSFW_CONFIG,
    Detector,
} from "./modules/detector.js";
import Queue from "./modules/queues.js";
import Settings from "./modules/settings.js";

var settings;
var queue;
var detector = new Detector();

const loadModels = async () => {
    try {
        await detector.initHuman();
        await detector.initNsfwModel();
    } catch (e) {
        console.log("Error loading models", e);
        throw e;
    }
};

const handleImageDetection = (request, sender, sendResponse) => {
    queue.add(
        request.image,
        (result) => {
            sendResponse(result);
        },
        (error) => {
            error.type = "error";
            sendResponse(error);
        }
    );
};
let activeFrame = false;
let frameImage = new Image();

const handleVideoDetection = async (request, sender, sendResponse) => {
    const { frame } = request;
    const { data, timestamp } = frame;
    if (activeFrame) {
        sendResponse({ result: "skipped" });
        return;
    }
    activeFrame = true;
    frameImage.onload = () => {
        runDetection(frameImage, true)
            .then((result) => {
                activeFrame = false;
                sendResponse({ type: "detectionResult", result, timestamp });
            })
            .catch((e) => {
                console.log("HB== error in detectImage", e);
                activeFrame = false;
                sendResponse({ result: "error" });
            });
    };
    frameImage.onerror = (e) => {
        console.log("HB== image error", e);
        activeFrame = false;
        sendResponse({ result: "error" });
    };
    frameImage.src = data;
};

const startListening = (ready) => {
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
        if (!["imageDetection", "videoDetection"].includes(request.type)) return;
        ready.then(() => {
            if (request.type === "imageDetection") {
                handleImageDetection(request, sender, sendResponse);
            } else {
                handleVideoDetection(request, sender, sendResponse);
            }
        }).catch((error) => sendResponse({ type: "error", message: String(error) }));
        return true;
    });
};

const runDetection = async (img, isVideo = false) => {
    if (!settings?.shouldDetect() || !img) return false;
    const tensor = detector.human.tf.browser.fromPixels(img);
    // console.log("tensors count", human.tf.memory().numTensors);
    const nsfwResult = await detector.nsfwModelClassify(tensor, {
        ...NSFW_CONFIG,
        skipTime: 0,
    });
    if (!Array.isArray(nsfwResult) || !nsfwResult.length) {
        detector.human.tf.dispose(tensor);
        throw new Error("Media classification failed");
    }
    // console.log("offscreen nsfw result", nsfwResult);
    const strictness = settings.getStrictness();
    if (containsNsfw(nsfwResult, strictness)) {
        try {
            return await locateNsfwRegions(tensor, strictness);
        } finally {
            detector.human.tf.dispose(tensor);
        }
    }
    if (!settings.shouldDetectGender()) {
        detector.human.tf.dispose(tensor);
        return false; // no need to run gender detection if it's not enabled
    }
    try {
        const predictions = await detector.humanModelClassify(tensor);
        return getGenderFaceRegions(
            predictions,
            settings.shouldDetectMale(),
            settings.shouldDetectFemale()
        );
    } finally {
        detector.human.tf.dispose(tensor);
    }
};

// The bundled classifier returns a single label. Test overlapping crops to
// approximate regions, with a full-media cover when crops are inconclusive.
async function locateNsfwRegions(tensor, strictness) {
    const tf = detector.human.tf;
    const [height, width, channels] = tensor.shape;
    if (tensor.shape.length !== 3 || height < 32 || width < 32) return "nsfw";
    const cropHeight = Math.ceil(height * 0.6);
    const cropWidth = Math.ceil(width * 0.6);
    const regions = [];
    try {
        for (const y of [0, height - cropHeight]) {
            for (const x of [0, width - cropWidth]) {
                const crop = tf.slice(tensor, [y, x, 0], [cropHeight, cropWidth, channels]);
                try {
                    const result = await detector.nsfwModelClassify(crop, {
                        ...NSFW_CONFIG,
                        skipTime: 0,
                    });
                    if (containsNsfw(result, strictness)) {
                        regions.push([x / width, y / height, cropWidth / width, cropHeight / height]);
                    }
                } finally {
                    tf.dispose(crop);
                }
            }
        }
    } catch (error) {
        console.warn("Region detection unavailable", error);
        return "nsfw";
    }
    if (!regions.length || regions.length === 4) return "nsfw";
    return { type: "nsfw", regions };
}

const init = async () => {
    settings = await Settings.init();
    await loadModels();
    queue = new Queue(runDetection);
};

startListening(init());
