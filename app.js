const form = document.querySelector("#scan-form");
const urlInput = document.querySelector("#url-input");
const scanButton = document.querySelector("#scan-button");
const state = document.querySelector("#state");
const results = document.querySelector("#results");

const securityHeaders = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy"
];

function setState(message, type = "idle") {
  state.textContent = message;
  state.className = `state ${type}`;
}

function text(value, fallback = "--") {
  if (value === undefined || value === null || value === "") return fallback;
  return String(value);
}

function row(label, value) {
  return `<div><span>${label}</span><strong>${text(value)}</strong></div>`;
}

function renderFindings(findings) {
  const container = document.querySelector("#findings");
  document.querySelector("#finding-count").textContent = `${findings.length}`;
  if (!findings.length) {
    container.innerHTML = `<div class="finding low"><strong>No major findings</strong><p>The scanned response passed the current checks.</p></div>`;
    return;
  }
  container.innerHTML = findings
    .map((item) => `<div class="finding ${item.level}"><strong>${item.title}</strong><p>${item.detail}</p></div>`)
    .join("");
}

function renderTlsDns(data) {
  const cert = data.certificate;
  const dns = data.dnsRecords || {};
  document.querySelector("#tls-dns").innerHTML = [
    row("Certificate", cert ? `${cert.subject} via ${cert.issuer}` : "Not available"),
    row("Valid until", cert ? `${cert.validTo} (${cert.daysRemaining} days)` : "Not available"),
    row("A records", (dns.A || []).join(", ") || "None"),
    row("AAAA records", (dns.AAAA || []).join(", ") || "None"),
    row("MX records", (dns.MX || []).map((mx) => `${mx.exchange} (${mx.priority})`).join(", ") || "None"),
    row("Name servers", (dns.NS || []).join(", ") || "None")
  ].join("");
}

function renderLinks(linkData) {
  const tbody = document.querySelector("#links-table");
  document.querySelector("#link-count").textContent = `${linkData.checked} checked`;
  if (!linkData.results.length) {
    tbody.innerHTML = `<tr><td colspan="4">No crawlable links were found on the page.</td></tr>`;
    return;
  }
  tbody.innerHTML = linkData.results
    .map(
      (link) => `<tr>
        <td>${link.url}</td>
        <td>${link.internal ? "Internal" : "External"}</td>
        <td><span class="pill ${link.ok ? "" : "bad"}">${link.status || "ERR"}</span></td>
        <td>${link.durationMs ? `${link.durationMs} ms` : text(link.error, "--")}</td>
      </tr>`
    )
    .join("");
}

function renderHeaders(headers) {
  document.querySelector("#headers").innerHTML = securityHeaders
    .map((header) => `<div class="header-item ${headers[header] ? "ok" : ""}">${headers[header] ? "Present" : "Missing"}: ${header}</div>`)
    .join("");
}

function renderTech(tech) {
  document.querySelector("#tech").innerHTML = [
    row("Server", tech.server),
    row("Powered by", tech.poweredBy),
    row("Generator", tech.generator),
    row("Framework hints", tech.frameworks?.join(", ") || "None detected")
  ].join("");
}

function render(data) {
  document.querySelector("#score").textContent = data.security.score;
  document.querySelector("#status").textContent = `${data.status} ${data.statusMessage}`;
  document.querySelector("#response-time").textContent = `${data.responseTimeMs} ms`;
  document.querySelector("#links-summary").textContent = `${data.links.healthy}/${data.links.checked} healthy`;
  document.querySelector("#final-url").textContent = data.finalUrl;

  renderFindings(data.security.findings);
  renderTlsDns(data);
  renderLinks(data.links);
  renderHeaders(data.headers);
  renderTech(data.tech);
  results.classList.remove("hidden");
}

async function analyze(url) {
  scanButton.disabled = true;
  results.classList.add("hidden");
  setState("Scanning live URL, redirects, TLS, DNS, headers, and links...", "loading");

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Scan failed.");
    render(data);
    setState(`Scan complete for ${data.hostname}.`, "idle");
  } catch (error) {
    setState(error.message, "error");
  } finally {
    scanButton.disabled = false;
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  analyze(urlInput.value);
});

document.querySelectorAll("[data-url]").forEach((button) => {
  button.addEventListener("click", () => {
    urlInput.value = button.dataset.url;
    analyze(button.dataset.url);
  });
});
