let state = { user: null, dreams: [], currentDream: null };

function escapeHtml(s) { return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;"); }

function toast(msg, error=false) {
  const el = document.getElementById("toast");
  el.textContent = msg; el.className = "toast" + (error ? " error" : "");
  el.style.display = "block"; setTimeout(() => el.style.display="none", 4000);
}

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const r = await fetch(path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "Erro desconhecido");
  return data;
}

async function loadMe() {
  try {
    const data = await api("GET", "/api/me");
    state.user = data.user; state.dreams = data.dreams;
    document.getElementById("userName").textContent = state.user.name;
    renderDreamList();
    document.getElementById("auth-screen").style.display = "none";
    document.getElementById("main-screen").style.display = "flex";
  } catch { return false; }
  return true;
}

function renderDreamList() {
  const list = document.getElementById("dreamList");
  list.innerHTML = state.dreams.map(d =>
    `<div class="item" data-id="${escapeHtml(d.id)}" style="cursor:pointer">
      <header><strong>${escapeHtml(d.title || "Sem título")}</strong><time>${d.date || d.created_at?.slice(0,10) || ""}</time></header>
     </div>`
  ).join("");
  list.querySelectorAll("[data-id]").forEach(el => el.addEventListener("click", () => openDream(el.dataset.id)));
}

async function openDream(id) {
  state.currentDream = state.dreams.find(d => d.id === id);
  if (!state.currentDream) return;
  document.getElementById("dreamTitle").textContent = state.currentDream.title || "Sonho";
  document.getElementById("readingContent").textContent = "Carregando…";
  document.getElementById("readingLoading").style.display = "none";
  document.getElementById("reading-panel").style.display = "block";
  document.getElementById("empty-panel").style.display = "none";
  document.getElementById("dream-form-panel").style.display = "none";
  try {
    const r = await api("GET", `/api/dreams/${id}/reading`);
    document.getElementById("readingContent").textContent = r.interpretation;
  } catch {
    document.getElementById("readingContent").innerHTML = `<button id="genBtn">Gerar reflexão</button>`;
    document.getElementById("genBtn").onclick = () => generateReading(id);
  }
}

async function generateReading(id) {
  const content = document.getElementById("readingContent");
  const loading = document.getElementById("readingLoading");
  content.style.display = "none"; loading.style.display = "block";
  try {
    const r = await api("POST", `/api/dreams/${id}/read`, {});
    content.textContent = r.interpretation;
  } catch (e) { toast(e.message, true); content.textContent = "Não foi possível gerar a reflexão."; }
  finally { content.style.display = "block"; loading.style.display = "none"; }
}

document.getElementById("loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    await api("POST", "/api/login", { email: fd.get("email"), password: fd.get("password") });
    await loadMe();
  } catch (err) { toast(err.message, true); }
});

document.getElementById("registerForm").addEventListener("submit", async e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    await api("POST", "/api/register", { email: fd.get("email"), password: fd.get("password"), displayName: fd.get("displayName") });
    toast("Conta criada. Entrando…");
    await api("POST", "/api/login", { email: fd.get("email"), password: fd.get("password") });
    await loadMe();
  } catch (err) { toast(err.message, true); }
});

document.getElementById("showRegister").addEventListener("click", e => { e.preventDefault(); document.getElementById("login-panel").style.display="none"; document.getElementById("register-panel").style.display="block"; });
document.getElementById("showLogin").addEventListener("click", e => { e.preventDefault(); document.getElementById("register-panel").style.display="none"; document.getElementById("login-panel").style.display="block"; });
document.getElementById("logoutBtn").addEventListener("click", async () => { await api("POST", "/api/logout"); location.reload(); });
document.getElementById("newDreamBtn").addEventListener("click", () => { document.getElementById("dream-form-panel").style.display="block"; document.getElementById("reading-panel").style.display="none"; document.getElementById("empty-panel").style.display="none"; });
document.getElementById("cancelDreamBtn").addEventListener("click", () => { document.getElementById("dream-form-panel").style.display="none"; document.getElementById("empty-panel").style.display="block"; });

document.getElementById("dreamForm").addEventListener("submit", async e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    const d = await api("POST", "/api/dreams", { text: fd.get("text"), title: fd.get("title"), date: fd.get("date"), context: fd.get("context"), isOrigin: fd.get("isOrigin") === "on" });
    toast("Sonho salvo. Gerando reflexão…");
    const me = await api("GET", "/api/me"); state.dreams = me.dreams; renderDreamList();
    await openDream(d.id); generateReading(d.id);
    document.getElementById("dream-form-panel").style.display = "none";
    e.target.reset();
  } catch (err) { toast(err.message, true); }
});

// Auto-load
loadMe();
