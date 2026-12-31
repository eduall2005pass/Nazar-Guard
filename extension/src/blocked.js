import { MESSAGES } from "./blocked-messages.js";
let index = Math.floor(Math.random() * MESSAGES.length);
try {
    if (sessionStorage.getItem("lastNazarMessage") === String(index)) index = (index + 1) % MESSAGES.length;
    sessionStorage.setItem("lastNazarMessage", String(index));
} catch {}
const message = MESSAGES[index];
document.getElementById("message").textContent = message.text;
if (message.source) {
    const source = document.getElementById("source");
    source.textContent = "— " + message.source;
    source.hidden = false;
}
document.getElementById("back").addEventListener("click", () => history.back());
