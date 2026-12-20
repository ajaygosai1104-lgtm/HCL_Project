// Frontend logic: calls the Flask API with fetch() and renders the results.
const $ = (id) => document.getElementById(id);
const DNS_INFO = {
  A: "IPv4 address", AAAA: "IPv6 address", MX: "Mail servers", NS: "Name servers",
  TXT: "Text records", CNAME: "Canonical name", SOA: "Start of Authority",
};
const WHOIS_ROWS = [
  ["domain_name", "Domain name"], ["registrar", "Registrar"], ["creation_date", "Registration date"],
  ["expiration_date", "Expiration date"], ["updated_date", "Last updated"], ["status", "Domain status"],
  ["name_servers", "Name servers"], ["registrant_org", "Registrant organization"],
];
let current = null; // last successful result, used by the export button

// Build elements with textContent only (never innerHTML) so lookup data cannot inject HTML.
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function copyBtn(text) {
  const b = el("button", "copy", "Copy");
  b.type = "button";
  b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
    } catch { // fallback for non-secure contexts
      const t = document.createElement("textarea");
      t.value = text; document.body.appendChild(t); t.select();
      document.execCommand("copy"); t.remove();
    }
    b.textContent = "Copied"; b.classList.add("done");
    setTimeout(() => { b.textContent = "Copy"; b.classList.remove("done"); }, 1300);
  });
  return b;
}

function showError(msg) { const e = $("error"); e.textContent = msg; e.hidden = !msg; }

function renderDNS(dns) {
  const grid = $("dnsGrid"); grid.replaceChildren();
  for (const type of Object.keys(DNS_INFO)) {
    const d = dns[type];
    const card = el("div", "card glass" + (type === "SOA" || type === "TXT" ? " wide" : ""));
    const h = el("h4", "", type + " record"); h.appendChild(el("small", "", DNS_INFO[type]));
    card.appendChild(h);
    if (d.records.length) {
      d.records.forEach((r) => {
        const row = el("div", "item"); row.appendChild(el("span", "val", r)); row.appendChild(copyBtn(r));
        card.appendChild(row);
      });
    } else {
      card.appendChild(el("p", "na", d.error === "No record found" || d.error === "NXDOMAIN"
        ? "Not available: no " + type + " record published." : "Not available: " + d.error));
    }
    grid.appendChild(card);
  }
}

function renderWhois(w) {
  const box = $("whoisCard"); box.replaceChildren();
  if (w.error) { box.appendChild(el("p", "na", w.error)); return; }
  WHOIS_ROWS.forEach(([key, label]) => {
    const v = w.fields[key];
    const row = el("div", "wrow"); row.appendChild(el("span", "lbl", label));
    const vals = el("div", "vals");
    if (v === null || v === undefined) {
      vals.appendChild(el("span", "na", key === "registrant_org"
        ? "Not publicly available (likely privacy-protected)" : "Not available"));
      row.appendChild(vals);
    } else {
      (Array.isArray(v) ? v : [v]).forEach((x) => vals.appendChild(el("div", "val", x)));
      row.appendChild(vals); row.appendChild(copyBtn(Array.isArray(v) ? v.join("\n") : v));
    }
    box.appendChild(row);
  });
}

async function search() {
  const domain = $("domain").value.trim();
  showError(""); $("results").hidden = true; current = null;
  if (!domain) { showError("Please enter a domain name, e.g. example.com"); return; }
  $("loader").hidden = false; $("searchBtn").disabled = true;
  try {
    const res = await fetch("/api/lookup?domain=" + encodeURIComponent(domain));
    const data = await res.json();
    if (!res.ok) { showError(data.error || "Lookup failed."); return; }
    current = data;
    $("target").textContent = data.domain;
    renderDNS(data.dns); renderWhois(data.whois);
    $("results").hidden = false;
  } catch {
    showError("Could not reach the server. Make sure the Flask app is running and try again.");
  } finally {
    $("loader").hidden = true; $("searchBtn").disabled = false;
  }
}

// Build a plain-text report and download it as a .txt file
function exportReport() {
  if (!current) return;
  const L = ["DNS & WHOIS INFORMATION REPORT", "=".repeat(40),
    "Domain   : " + current.domain, "Generated: " + current.generated, "",
    "--- DNS RECORDS ---"];
  for (const t of Object.keys(DNS_INFO)) {
    const d = current.dns[t];
    L.push("", `[${t}] ${DNS_INFO[t]}`);
    if (d.records.length) d.records.forEach((r) => L.push("  " + r));
    else L.push("  Not available (" + d.error + ")");
  }
  L.push("", "--- WHOIS INFORMATION ---");
  if (current.whois.error) L.push(current.whois.error);
  else WHOIS_ROWS.forEach(([k, label]) => {
    const v = current.whois.fields[k];
    L.push(label + ": " + (v == null ? "Not available / privacy-protected" : Array.isArray(v) ? v.join(", ") : v));
  });
  L.push("", "Source: public DNS and WHOIS data only.");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([L.join("\n")], { type: "text/plain" }));
  a.download = current.domain + "-report.txt";
  a.click(); URL.revokeObjectURL(a.href);
}

$("searchBtn").addEventListener("click", search);
$("domain").addEventListener("keydown", (e) => { if (e.key === "Enter") search(); });
$("exportBtn").addEventListener("click", exportReport);