// All communication with the FastAPI backend lives in this file.
// Requests go to "/api/..." and Vite forwards them to http://127.0.0.1:8000.

async function request(path, options = {}) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
  } catch {
    throw new Error("Cannot reach the PhishTrace backend. Is it running on port 8000? (see README)");
  }
  if (!res.ok) {
    let message = `Request failed (HTTP ${res.status}).`;
    try {
      const data = await res.json();
      if (typeof data.detail === "string") message = data.detail;
      else if (Array.isArray(data.detail)) message = data.detail.map((d) => d.msg).join(" ");
    } catch {
      if (res.status === 502 || res.status === 504 || res.status === 500)
        message = "Cannot reach the PhishTrace backend. Is it running on port 8000? (see README)";
    }
    throw new Error(message);
  }
  return res.json();
}

export const api = {
  investigateUrl: (url) => request("/investigate/url", { method: "POST", body: JSON.stringify({ url }) }),
  investigateWebsite: (url) => request("/investigate/website", { method: "POST", body: JSON.stringify({ url }) }),
  investigateEmail: (content, sender) =>
    request("/investigate/email", { method: "POST", body: JSON.stringify({ content, sender }) }),
  getInvestigation: (id) => request(`/investigations/${id}`),
  listInvestigations: (params = {}) => request(`/investigations?${new URLSearchParams(params)}`),
  deleteInvestigation: (id) => request(`/investigations/${id}`, { method: "DELETE" }),
  stats: () => request("/stats"),
  status: () => request("/status"),
  pdfUrl: (id) => `/api/investigations/${id}/pdf`,
};
