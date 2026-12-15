import init, { decode, game_version } from "./pkg/pcap2good.js";

let initialised = null;

async function ensureInitialised() {
  initialised ??= init();
  await initialised;
}

self.addEventListener("message", async (event) => {
  const message = event.data;

  if (message?.type === "version") {
    try {
      await ensureInitialised();
      self.postMessage({ type: "version", version: game_version() });
    } catch (error) {
      self.postMessage({
        type: "version-error",
        error: error?.message ?? String(error),
      });
    }
    return;
  }

  const { file } = message;

  try {
    await ensureInitialised();

    const bytes = new Uint8Array(await file.arrayBuffer());
    const result = decode(bytes);
    self.postMessage({ ok: true, result });
  } catch (error) {
    const message = error?.message ?? String(error);
    self.postMessage({ ok: false, error: message });
  }
});
