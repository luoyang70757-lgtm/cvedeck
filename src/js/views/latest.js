// Latest vulnerabilities: newest by publish date, with time-window and severity filters.
import { html, invoke, fmtNum, $, store } from "../core.js";
import { infiniteTracks, filterBar, wireFilters, wireCards } from "../ui.js";

export async function latest({ view, query }) {
  const f = { sort: "new", since_days: 30 };
  try {
    const raw = query?.get?.("f");
    if (raw) Object.assign(f, JSON.parse(raw));
  } catch {}
  view.className = "view";
  const newest = store.stats?.newest ? String(store.stats.newest).slice(0, 10) : "";
  view.innerHTML = String(html`
    <div style="padding:10px 0 4px">
      <div class="eyebrow">Fresh from the feeds</div>
      <h1 class="h-xl" style="font-size:44px">Latest vulnerabilities</h1>
      <p class="lead" style="margin-top:8px">
        <span>Newest CVEs and advisories by publish date.</span>
        ${newest ? html` <span>Newest entry in your library:</span> <b class="mono">${newest}</b>.` : ""}
        <span>Narrow by time window, severity or exploitation status.</span>
        <span>Pick Recently updated to see what NVD changed most recently instead.</span>
      </p>
      <div class="muted" id="lt-total" style="margin-top:6px">&nbsp;</div>
    </div>
    <div id="lt-f">${filterBar(f)}</div>
    <div id="lt-t"></div>`);

  const load = () =>
    infiniteTracks($("#lt-t", view), (offset, limit) => invoke("list", { filters: f, offset, limit }), {
      onTotal: (t) => {
        $("#lt-total", view).textContent = `${fmtNum(t)} vulnerabilities`;
      },
    });

  wireFilters($("#lt-f", view), f, () => {
    history.replaceState(null, "", `#/latest?f=${encodeURIComponent(JSON.stringify(f))}`);
    load();
  });
  wireCards($("#lt-t", view));
  await load();
}
