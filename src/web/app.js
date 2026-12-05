import { ESPLoader, Transport } from "https://unpkg.com/esptool-js@0.4.5/bundle.js";

const FIRMWARE_URL = "./merged-firmware.bin";
const USB_FILTERS = [
  { usbVendorId: 0x10C4 }, // Silicon Labs CP210x
  { usbVendorId: 0x1A86 }, // QinHeng CH340 / CH9102
  { usbVendorId: 0x0403 }, // FTDI
  { usbVendorId: 0x303A }  // Espressif USB
];

const statusEl = document.getElementById("status");
const logEl = document.getElementById("log");
const flashBtn = document.getElementById("flashBtn");
const autoFlashToggle = document.getElementById("autoFlashToggle");
const progressBar = document.getElementById("progressBar");

let isFlashing = false;
let cachedBinaryString = null;

function setStatus(text, tone = "") {
  statusEl.textContent = text;
  statusEl.className = `pill ${tone}`.trim();
}

function log(line) {
  logEl.textContent += line + "\n";
  logEl.scrollTop = logEl.scrollHeight;
}

const terminal = {
  clean() { logEl.textContent = ""; },
  writeLine(data) { log(data); },
  write(data) { logEl.textContent += data; }
};

async function getFirmwareBinaryString() {
  if (cachedBinaryString) return cachedBinaryString;
  log(`Downloading ${FIRMWARE_URL}...`);
  const res = await fetch(FIRMWARE_URL, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to fetch firmware (HTTP ${res.status})`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  const chunks = [];
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + step)));
  }
  cachedBinaryString = chunks.join("");
  return cachedBinaryString;
}

async function flashPort(port) {
  if (isFlashing) return;
  isFlashing = true;
  flashBtn.disabled = true;
  progressBar.value = 0;
  logEl.textContent = "";
  setStatus("Connecting to bootloader...", "busy");

  let transport = null;
  try {
    const firmwareData = await getFirmwareBinaryString();
    transport = new Transport(port, true);
    const loader = new ESPLoader({
      transport,
      baudrate: 460800,
      terminal
    });

    const chip = await loader.main();
    log(`Detected chip: ${chip}`);
    setStatus(`Flashing ${chip}...`, "busy");

    await loader.writeFlash({
      fileArray: [{ data: firmwareData, address: 0x0 }],
      flashSize: "keep",
      eraseAll: false,
      compress: true,
      reportProgress: (_idx, written, total) => {
        const pct = Math.round((written / total) * 100);
        progressBar.value = pct;
        setStatus(`Flashing: ${pct}%`, "busy");
      }
    });

    await loader.after("hard_reset");
    progressBar.value = 100;
    setStatus("Flashed! Blue LED on ESP32 is solid ON.", "ok");
    log("\nDone! ESP32 rebooted and ready to pair with Pokémon GO.");
  } catch (err) {
    setStatus("Flash failed", "err");
    log(`\n[ERROR] ${err.message}`);
  } finally {
    if (transport) {
      try { await transport.disconnect(); } catch (_) {}
    }
    isFlashing = false;
    flashBtn.disabled = false;
  }
}

flashBtn.addEventListener("click", async () => {
  if (!("serial" in navigator)) {
    setStatus("Web Serial unsupported (use Chrome/Edge)", "err");
    return;
  }
  try {
    const port = await navigator.serial.requestPort({ filters: USB_FILTERS });
    await flashPort(port);
  } catch (err) {
    log(`Cancelled: ${err.message}`);
  }
});

if ("serial" in navigator) {
  navigator.serial.addEventListener("connect", async (event) => {
    if (!autoFlashToggle.checked) return;
    log("Authorized ESP32 plugged in — auto-flashing...");
    await new Promise((r) => setTimeout(r, 400));
    await flashPort(event.target);
  });
}
