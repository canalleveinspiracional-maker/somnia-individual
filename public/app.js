let state = { user: null, dreams: [], currentDream: null };

function escapeHtml(s) { return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;"); }

function renderMarkdown(raw) {
  if (!raw) return "";
  let s = escapeHtml(raw);
  s = s.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");
  s = s.replace(/^#{3}\s+(.+)$/gm, "<h3>$1</h3>");
  s = s.replace(/^#{2}\s+(.+)$/gm, "<h3>$1</h3>");
  s = s.replace(/^#{1}\s+(.+)$/gm, "<h3>$1</h3>");
  s = s.split(/\n{2,}/).map(p => `<p>${p.replace(/\n/g,"<br>")}</p>`).join("");
  return s;
}

function fmtDate(raw) {
  if (!raw) return "";
  try {
    const d = new Date(raw.length === 10 ? raw + "T12:00:00" : raw);
    return d.toLocaleDateString("pt-BR", { day:"2-digit", month:"short", year:"numeric" });
  } catch { return raw.slice(0,10); }
}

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
      <header><strong>${escapeHtml(d.title || "Sonho")}</strong><time>${fmtDate(d.date || d.created_at)}</time></header>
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
  document.getElementById("regenerateReadingBtn").style.display = "none";
  document.getElementById("reading-panel").style.display = "block";
  document.getElementById("empty-panel").style.display = "none";
  document.getElementById("dream-form-panel").style.display = "none";
  try {
    const r = await api("GET", `/api/dreams/${id}/reading`);
    document.getElementById("readingContent").innerHTML = renderMarkdown(r.interpretation);
    document.getElementById("regenerateReadingBtn").style.display = "inline-flex";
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
    content.innerHTML = renderMarkdown(r.interpretation);
    document.getElementById("regenerateReadingBtn").style.display = "inline-flex";
  } catch (e) { toast(e.message, true); content.textContent = "Não foi possível gerar a reflexão."; }
  finally { content.style.display = "block"; loading.style.display = "none"; }
}

document.getElementById("regenerateReadingBtn").addEventListener("click", async () => {
  if (!state.currentDream) return;
  const ok = confirm("Gerar uma nova leitura com a calibração atual? A leitura anterior continuará preservada no histórico interno.");
  if (!ok) return;
  await generateReading(state.currentDream.id);
});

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
    const result = await api("POST", "/api/register", { email: fd.get("email"), password: fd.get("password"), displayName: fd.get("displayName") });
    if (result.verificationRequired) {
      if (result.emailSent) {
        toast("Conta criada. Confira seu e-mail para ativá-la.");
        showAuthPanel("login-panel");
      } else {
        toast("Conta criada, mas o e-mail não saiu. Solicite um novo envio.", true);
        showAuthPanel("resend-panel");
        document.querySelector('#resendForm input[name="email"]').value = fd.get("email");
      }
      e.target.reset();
    } else {
      toast("Conta criada. Entrando…");
      await api("POST", "/api/login", { email: fd.get("email"), password: fd.get("password") });
      await loadMe();
    }
  } catch (err) { toast(err.message, true); }
});

function showAuthPanel(id) {
  ["login-panel", "register-panel", "forgot-panel", "resend-panel", "reset-panel"].forEach(x => document.getElementById(x).style.display = x === id ? "block" : "none");
}
document.getElementById("showRegister").addEventListener("click", e => { e.preventDefault(); showAuthPanel("register-panel"); });
document.getElementById("showLogin").addEventListener("click", e => { e.preventDefault(); showAuthPanel("login-panel"); });
document.getElementById("showForgot").addEventListener("click", e => { e.preventDefault(); showAuthPanel("forgot-panel"); });
document.getElementById("showResend").addEventListener("click", e => { e.preventDefault(); showAuthPanel("resend-panel"); });
document.querySelectorAll(".backLogin").forEach(el => el.addEventListener("click", e => { e.preventDefault(); showAuthPanel("login-panel"); }));

document.getElementById("forgotForm").addEventListener("submit", async e => {
  e.preventDefault(); const fd = new FormData(e.target);
  try { const r = await api("POST", "/api/request-password-reset", { email: fd.get("email") }); toast(r.message); showAuthPanel("login-panel"); }
  catch (err) { toast(err.message, true); }
});

document.getElementById("resendForm").addEventListener("submit", async e => {
  e.preventDefault(); const fd = new FormData(e.target);
  try { const r = await api("POST", "/api/resend-verification", { email: fd.get("email") }); toast(r.message); showAuthPanel("login-panel"); }
  catch (err) { toast(err.message, true); }
});

document.getElementById("resetForm").addEventListener("submit", async e => {
  e.preventDefault(); const fd = new FormData(e.target); const token = new URLSearchParams(location.search).get("reset");
  try {
    await api("POST", "/api/reset-password", { token, password: fd.get("password") });
    history.replaceState({}, "", "/"); toast("Senha atualizada. Entre com a nova senha."); showAuthPanel("login-panel");
  } catch (err) { toast(err.message, true); }
});
document.getElementById("logoutBtn").addEventListener("click", async () => { await api("POST", "/api/logout"); location.reload(); });
document.getElementById("exportEmailBtn").addEventListener("click", async () => {
  try { await api("POST", "/api/account/export-email", {}); toast("Arquivo do último mês enviado para seu e-mail."); }
  catch (err) { toast(err.message, true); }
});
document.getElementById("deleteAccountBtn").addEventListener("click", async () => {
  const ok = confirm("Esta ação apaga imediatamente sua conta, sonhos e leituras. Não poderá ser desfeita. Se quiser uma cópia do último mês, cancele agora e use o botão de envio por e-mail. Deseja excluir tudo?");
  if (!ok) return;
  const typed = prompt('Para confirmar, digite EXCLUIR');
  if (typed !== "EXCLUIR") return toast("Exclusão cancelada.");
  const password = prompt("Digite sua senha atual para confirmar a exclusão definitiva:");
  if (!password) return toast("Exclusão cancelada.");
  try { await api("DELETE", "/api/account", { password }); location.reload(); }
  catch (err) { toast(err.message, true); }
});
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

// Auto-load / links de e-mail
const params = new URLSearchParams(location.search);
if (params.get("reset")) showAuthPanel("reset-panel");
else {
  loadMe();
  if (params.get("verified") === "1") { history.replaceState({}, "", "/"); setTimeout(() => toast("E-mail confirmado. Agora você pode entrar."), 100); }
  if (params.get("verified") === "invalid") { history.replaceState({}, "", "/"); setTimeout(() => toast("Link de confirmação inválido ou expirado.", true), 100); }
}
