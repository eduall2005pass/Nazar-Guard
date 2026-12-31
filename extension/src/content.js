import { attachObserversListener } from "./modules/observers.js";
import Settings from "./modules/settings.js";

if (window.self === window.top) {
    attachObserversListener();
    Settings.init().catch(console.error);
}
