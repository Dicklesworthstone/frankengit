// Added by worker.js to FrankenGit's own browser interface at /forge/<slug>.git/ui/.
// This script supplies site navigation and presentation defaults only. The live interface keeps
// the caller's actual scoped token in page memory; its connection and recovery identity must
// never be fabricated, hidden, automatically submitted, or replaced by the site's probe token.
// Public browsing remains available through the generated pages, whose route checks fg's live
// canonical visibility before disclosure.
//
// Three choices are made for this repository. History opens on the recent first-parent chain,
// because the complete graph (about 6,000 commits) is more than one bounded all-parents read
// allows; the view selector still offers all parents. Search opens on indexed content words,
// because a literal or regex scan of the whole snapshot exceeds its work limit here while the
// index answers in seconds; the other modes stay in the selector. The caller still chooses when
// to connect and perform each read.

function strip() {
  const bar = document.createElement("div");
  bar.className = "fg-site";
  const back = document.createElement("a");
  back.className = "fg-site-home";
  back.href = "/forge/";
  back.textContent = "frankengit.com";
  bar.append(back);
  const repository = location.pathname.match(/^\/forge\/([a-z0-9][a-z0-9_-]{0,63})\.git(?:\/|$)/);
  if (repository) {
    const browse = document.createElement("a");
    browse.href = `/forge/${repository[1]}/`;
    browse.textContent = "Public repository pages";
    bar.append(browse);
  }
  const note = document.createElement("span");
  note.className = "fg-site-note";
  note.textContent = "Live tools use the scoped token you enter. The forge checks its permissions.";
  bar.append(note);
  document.body.prepend(bar);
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

function defaults() {
  firstParentHistory();
  indexedSearch();
}

strip();
// Apply presentation defaults after the interface's own modules attach their handlers.
if (document.readyState === "complete") setTimeout(defaults, 50);
else addEventListener("load", () => setTimeout(defaults, 50), { once: true });
