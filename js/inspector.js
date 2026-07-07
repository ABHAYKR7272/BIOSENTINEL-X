/* ===================================================================
   BIOSENTINEL X — inspector.js
   A universal click-to-inspect detail panel. Any visualization or list
   row can call BX.Inspector.show(title, rows, actions) to slide in a
   formatted detail view (key/value rows + optional action buttons).
   =================================================================== */
(function (BX) {
  "use strict";
  let root = null, body = null, titleEl = null, actionsEl = null;

  function ensure() {
    if (root) return;
    root = BX.el("div", "inspector");
    root.id = "inspector";
    root.hidden = true;
    root.innerHTML = `
      <div class="insp-backdrop" data-close></div>
      <div class="insp-panel glass">
        <div class="insp-head">
          <h3 id="insp-title">DETAIL</h3>
          <button class="icon-btn" data-close aria-label="Close">
            <svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg>
          </button>
        </div>
        <div class="insp-body" id="insp-body"></div>
        <div class="insp-actions" id="insp-actions"></div>
      </div>`;
    document.body.appendChild(root);
    body = root.querySelector("#insp-body");
    titleEl = root.querySelector("#insp-title");
    actionsEl = root.querySelector("#insp-actions");
    root.addEventListener("click", (e) => {
      const t = e.target.closest("[data-close]");
      if (t) hide();
    });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") hide(); });
  }

  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
  function rowHtml(r) {
    if (r.value == null || r.value === "") return "";
    return `<div class="insp-row"><span class="insp-k">${esc(r.label)}</span>` +
           `<span class="insp-v ${r.cls || ""}">${esc(String(r.value))}</span></div>`;
  }

  function show(title, rows, actions) {
    ensure();
    titleEl.textContent = title || "DETAIL";
    const html = (rows || []).map(rowHtml).join("");
    body.innerHTML = html || `<div class="insp-empty">No further detail available.</div>`;
    actionsEl.innerHTML = "";
    (actions || []).forEach((a) => {
      const b = BX.el("button", "insp-btn " + (a.kind || ""), a.label);
      b.addEventListener("click", () => { try { a.onClick(); } catch (e) {} if (a.close !== false) hide(); });
      actionsEl.appendChild(b);
    });
    actionsEl.style.display = (actions && actions.length) ? "flex" : "none";
    root.hidden = false;
    requestAnimationFrame(() => root.classList.add("open"));
  }

  function hide() {
    if (!root) return;
    root.classList.remove("open");
    setTimeout(() => { if (root) root.hidden = true; }, 280);
  }

  BX.Inspector = { show, hide };
})(window.BX);
