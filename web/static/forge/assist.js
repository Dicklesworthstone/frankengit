// Added by worker.js to FrankenGit's own browser interface at /forge/frankengit.git/ui/.
//
// Every page of that interface asks for a repository token and keeps it in page memory. On
// frankengit.com the Worker replaces the Authorization header of every forwarded request with a
// read-only credential, so the token field only needs a well-formed placeholder. This script fills
// it, opens the page's read view, and adds a one-line strip saying where you are. It reads and
// changes no repository data itself.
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

function fill() {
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
}

strip();
// The interface's own modules attach their handlers as they load; fill after they have run.
if (document.readyState === "complete") setTimeout(fill, 50);
else addEventListener("load", () => setTimeout(fill, 50), { once: true });
