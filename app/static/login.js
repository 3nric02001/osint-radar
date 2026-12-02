/* OSINT-Radar – Anmeldung. Eigene Datei, weil die Content-Security-Policy keine Inline-Skripte erlaubt. */
(async () => {
  const form = document.getElementById("login-form");
  const err = document.getElementById("login-error");
  try {
    const st = await (await fetch("/api/auth/status")).json();
    if (st.setup_required) document.getElementById("setup-hint").classList.remove("hidden");
  } catch { /* Statusabfrage ist nur ein Hinweis */ }

  form.onsubmit = async (e) => {
    e.preventDefault();
    err.textContent = "";
    const btn = form.querySelector("button");
    btn.disabled = true;
    try {
      const r = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: form.username.value.trim(), password: form.password.value }),
      });
      if (r.ok) { location.replace("/"); return; }
      err.textContent = (await r.json().catch(() => ({}))).detail || r.statusText;
      form.password.value = "";
      form.password.focus();
    } catch (ex) {
      err.textContent = "Server nicht erreichbar";
    } finally {
      btn.disabled = false;
    }
  };
})();
