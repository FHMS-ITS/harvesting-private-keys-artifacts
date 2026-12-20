(function () {
  "use strict";

  async function loadInto(slot, pubkey, page, append) {
    const resp = await fetch("/pubkey/" + pubkey + "/leads?lpage=" + page);
    if (!resp.ok) {
      slot.insertAdjacentHTML("beforeend", "<p class='error'>failed to load leads</p>");
      return;
    }
    const html = await resp.text();
    if (append) {
      slot.insertAdjacentHTML("beforeend", html);
    } else {
      slot.innerHTML = html;
    }
  }

  document.addEventListener("click", function (ev) {
    const toggle = ev.target.closest(".expand");
    if (toggle) {
      const pubkey = toggle.dataset.pubkey;
      const slot = document.getElementById("leads-" + pubkey);
      const open = slot.hasAttribute("hidden");
      if (open) {
        slot.removeAttribute("hidden");
        if (!slot.dataset.loaded) {
          slot.dataset.loaded = "1";
          loadInto(slot, pubkey, 0, false);
        }
      } else {
        slot.setAttribute("hidden", "");
      }
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      return;
    }

    const more = ev.target.closest(".expand-more");
    if (more) {
      const pubkey = more.dataset.pubkey;
      const slot = document.getElementById("leads-" + pubkey);
      more.remove();
      loadInto(slot, pubkey, parseInt(more.dataset.next, 10), true);
    }
  });
})();
