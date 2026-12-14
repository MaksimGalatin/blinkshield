// Минимальный service worker: делает BlinkShield устанавливаемым приложением. Проверки всегда идут в сеть —
// устаревший вердикт из кеша опаснее, чем «нет сети».
self.addEventListener("install", (e) => self.skipWaiting());
self.addEventListener("activate", (e) => self.clients.claim());
self.addEventListener("fetch", () => {});
