// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Находит на странице ссылки Solana Blink / Action (dial.to/?action=…, solana-action:…, …/actions.json, …/api/actions/…)
// и ставит рядом значок «Check with BlinkShield»: он открывает проверку этой ссылки в новой вкладке.
// Читает только адреса ссылок; адрес видимой ссылки Blink отправляет на проверку в BlinkShield (не больше 5 на страницу); к кошельку не обращается.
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
    autoCheck(b, href.startsWith("solana-action:") ? href : url);
  }
  // Вердикт прямо на значке: не больше 5 проверок на странице (бережём лимит сервиса), только для видимых ссылок.
  let checks = 0;
  const LABEL = {RED: ["⛔ DANGER — do not sign", "#b91c1c"], YELLOW: ["⚠ CAREFUL — read first", "#b45309"], GREEN: ["✅ SAFE to open", "#047857"]};
  function autoCheck(badge, link) {
    const io = new IntersectionObserver((es) => {
      if (!es.some((e) => e.isIntersecting) || checks >= 5) return;
      io.disconnect(); checks++;
      badge.textContent = "🛡 checking…";
      fetch("https://blinkshield.vercel.app/api/inspect", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({url: link})})
        .then((r) => r.json()).then((rep) => {
          const l = LABEL[rep.traffic_light];
          if (l) { badge.textContent = "🛡 " + l[0]; badge.style.background = l[1]; badge.title = (rep.reasons || []).slice(0, 2).map((x) => x.message).join("\n"); }
          else { badge.textContent = "🛡 Check with BlinkShield"; }
        }).catch(() => { badge.textContent = "🛡 Check with BlinkShield"; });
    });
    io.observe(badge);
  }
  const scan = (root) => root.querySelectorAll && root.querySelectorAll("a[href]").forEach(mark);
  scan(document);
  new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => n.nodeType === 1 && (n.tagName === "A" ? mark(n) : scan(n))))).observe(document.body, {childList: true, subtree: true});
})();
