// SPDX-License-Identifier: MIT
// Находит на странице ссылки Solana Blink / Action (dial.to/?action=…, solana-action:…, …/actions.json, …/api/actions/…)
// и ставит рядом значок «Check with BlinkShield»: он открывает проверку этой ссылки в новой вкладке.
// Ничего не читает, кроме адресов ссылок; ничего никуда не отправляет сам; к кошельку не обращается.
(() => {
  const BLINK = /(dial\.to\/.*[?&]action=|^solana-action:|\/actions\.json$|\/api\/actions\/)/i;
  const CHECK = "https://blinkshield.vercel.app/?check=";
  function mark(a) {
    if (a.dataset.bsChecked) return;
    const href = a.getAttribute("href") || "";
    let url = href;
    try { url = new URL(href, location.href).href; } catch (e) { return; }
    if (!BLINK.test(url) && !BLINK.test(href)) return;
    a.dataset.bsChecked = "1";
    const b = document.createElement("a");
    b.href = CHECK + encodeURIComponent(href.startsWith("solana-action:") ? href : url);
    b.target = "_blank"; b.rel = "noopener noreferrer";
    b.textContent = "🛡 Check with BlinkShield";
    b.setAttribute("aria-label", "Check this Solana link with BlinkShield before you sign");
    b.style.cssText = "margin-left:6px;padding:1px 6px;border-radius:6px;font:12px/1.6 system-ui,sans-serif;background:#1d4ed8;color:#fff;text-decoration:none;white-space:nowrap";
    a.insertAdjacentElement("afterend", b);
  }
  const scan = (root) => root.querySelectorAll && root.querySelectorAll("a[href]").forEach(mark);
  scan(document);
  new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => n.nodeType === 1 && (n.tagName === "A" ? mark(n) : scan(n))))).observe(document.body, {childList: true, subtree: true});
})();
