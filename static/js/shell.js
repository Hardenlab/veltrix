/**
 * Shell behaviours: light/dark theme toggle, the mobile navigation drawer, and form fields shown only for one
 * choice of another field.
 *
 * The initial theme is set by the inline script in templates/base.html before
 * first paint; this file only handles the runtime toggle and persists it.
 */

const THEME_KEY = "theme";

function initThemeToggle() {
  const toggle = document.getElementById("themeToggle");
  if (!toggle) return;

  toggle.addEventListener("click", () => {
    const root = document.documentElement;
    const next = root.getAttribute("data-bs-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-bs-theme", next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      /* localStorage may be unavailable (private mode); the toggle still works for this page */
    }
  });
}

function initMobileDrawer() {
  const body = document.body;
  const setOpen = (open) => body.classList.toggle("has-drawer-open", open);

  document.addEventListener("click", (event) => {
    if (event.target.closest("[data-drawer-open]")) {
      setOpen(true);
    } else if (event.target.closest("[data-drawer-close]") || event.target.closest(".d-sidebar a[href]")) {
      setOpen(false);
    }
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") setOpen(false);
  });
}

/**
 * Fields marked data-show-when="name=value" are shown only while the form's field `name` has that value; hidden,
 * they are disabled so they are not sent. The wrapper hidden is the field's crispy block (div_id_<name>).
 */
function initConditionalFields() {
  const update = (root) => {
    root.querySelectorAll("[data-show-when]").forEach((input) => {
      const [name, value] = input.dataset.showWhen.split("=");
      const chosen = input.form?.elements[name];
      if (!chosen) return;
      const show = chosen.value === value;
      const wrapper = document.getElementById(`div_id_${input.name}`) || input.closest("fieldset") || input;
      wrapper.hidden = !show;
      input.disabled = !show;
    });
  };
  document.addEventListener("change", (event) => {
    if (event.target.form) update(event.target.form);
  });
  document.addEventListener("htmx:afterSwap", (event) => update(event.target));
  update(document);
}

/**
 * "Copy" buttons next to a command or configuration (.code-block): copies the text of its <pre>, then says it was
 * copied for a moment. Delegated, so it works on content htmx swaps in too.
 */
function initCopyButtons() {
  document.addEventListener("click", async (event) => {
    const button = event.target.closest(".code-copy");
    if (!button) return;
    const text = button.closest(".code-block")?.querySelector("pre")?.innerText;
    if (!text || !navigator.clipboard) return;
    await navigator.clipboard.writeText(text.trim());
    const label = button.textContent;
    button.textContent = button.dataset.copied || label;
    setTimeout(() => {
      button.textContent = label;
    }, 1500);
  });
}

initThemeToggle();
initMobileDrawer();
initConditionalFields();
initCopyButtons();
