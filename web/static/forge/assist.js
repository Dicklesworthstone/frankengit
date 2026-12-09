// Added by worker.js to FrankenGit's own browser interface at /forge/frankengit.git/ui/.
//
// Every page of that interface asks for a repository token and keeps it in page memory. On
// frankengit.com the Worker replaces the Authorization header of every forwarded request with a
// read-only credential, so the token field only needs a well-formed placeholder. This script fills
// it, opens the page's read view, and adds a one-line strip saying where you are. It reads and
// changes no repository data itself.
//
// Three choices are made for this repository. History opens on the recent first-parent chain,
// because the complete graph (about 6,000 commits) is more than one bounded all-parents read
// allows; the view selector still offers all parents. Search opens on indexed content words,
// because a literal or regex scan of the whole snapshot exceeds its work limit here while the
// index answers in seconds; the other modes stay in the selector. Branches and Tags connect and
// then list references in a second step, so here that step follows the connection.
const PLACEHOLDER = "0".repeat(64);

function strip() {
  const bar = document.createElement("div");
  bar.className = "fg-site";
  const back = document.createElement("a");
  back.href = "/forge/";
  back.textContent = "frankengit.com";
  const note = document.createElement("span");
  note.textContent = "Live forge, read-only. The token is supplied for you; anything that writes is refused.";
  bar.append(back, note);
  document.body.prepend(bar);
}

// Branches, Activity and a few other pages connect with a button outside any form.
function connectButton(input) {
  const scope = input.closest("section, form, main");
  return [...(scope?.querySelectorAll("button") ?? [])].find((b) => /^connect\b/i.test(b.textContent.trim()) && !b.disabled);
}

function choose(id, value, page) {
  const select = document.getElementById(id);
  if (!page.test(location.pathname) || !select?.querySelector(`option[value="${value}"]`)) return;
  select.value = value;
  select.dispatchEvent(new Event("change", { bubbles: true }));
}

function firstParentHistory() {
  choose("history-mode", "first-parent", /\/ui\/history\/$/);
}

function indexedSearch() {
  choose("mode", "indexed-content", /\/ui\/search\/$/);
}

// The list button is enabled once the connection is made; click it then, once.
function listReferences() {
  if (!/\/ui\/(branches|tags)\/$/.test(location.pathname)) return;
  const load = document.getElementById("load");
  if (!load) return;
  const click = () => {
    if (load.disabled) return false;
    load.click();
    return true;
  };
  if (click()) return;
  const watch = new MutationObserver(() => click() && watch.disconnect());
  watch.observe(load, { attributes: true, attributeFilter: ["disabled"] });
  setTimeout(() => watch.disconnect(), 15000);
}

function fill() {
  firstParentHistory();
  indexedSearch();
  let opened = false;
  for (const input of document.querySelectorAll('input[type="password"]')) {
    if (input.value || input.disabled) continue;
    input.value = PLACEHOLDER;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    (input.closest("label") ?? input).classList.add("fg-filled");
    if (input.id) document.querySelector(`label[for="${CSS.escape(input.id)}"]`)?.classList.add("fg-filled");
    if (opened) continue;
    // Open only the page's first connection, and only when nothing else it needs is missing.
    const form = input.form;
    if (form && form.checkValidity()) {
      opened = true;
      form.requestSubmit();
    } else if (!form) {
      const button = connectButton(input);
      if (button) {
        opened = true;
        button.click();
      }
    }
  }
  if (opened) listReferences();
}

strip();
// The interface's own modules attach their handlers as they load; fill after they have run.
if (document.readyState === "complete") setTimeout(fill, 50);
else addEventListener("load", () => setTimeout(fill, 50), { once: true });
