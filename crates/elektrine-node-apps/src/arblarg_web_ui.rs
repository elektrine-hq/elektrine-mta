//! Standalone CSP-safe browser chat UI served directly by `arblarg_node`.
//!
//! Lets non-Elektrine visitors join a Dedicated Node's Arblarg community
//! straight from their browser (with a node-local handle + token, optional
//! WebCrypto Ed25519 public key, and live WebSocket updates) without needing an
//! Elektrine account.

use crate::theme::ThemeConfig;

pub const ARBLARG_CHAT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

pub fn render_chat_html(
    domain: &str,
    theme: &ThemeConfig,
    sev_snp_attested: bool,
    invite_only: bool,
    prefill_invite: Option<&str>,
) -> String {
    let title = escape_html(if theme.title.trim().is_empty() {
        domain
    } else {
        theme.title.as_str()
    });
    let tagline = escape_html(&theme.tagline);
    let domain_esc = escape_html(domain);
    let invite_esc = escape_html(prefill_invite.unwrap_or(""));
    let elektrine_join_url = format!("https://elektrine.com/chat?join={}", escape_html(domain));

    let logo_html = match &theme.logo_data_url {
        Some(url) if url.starts_with("data:image/") => format!(
            r#"<img class="node-logo" src="{}" alt="" />"#,
            escape_html(url)
        ),
        _ => String::new(),
    };

    let banner_html = match &theme.banner_data_url {
        Some(url) if url.starts_with("data:image/") => format!(
            r#"<div class="node-banner-wrap"><img class="node-banner" src="{}" alt="" /></div>"#,
            escape_html(url)
        ),
        _ => String::new(),
    };

    let sev_badge = if sev_snp_attested {
        r#"<span class="pill pill-accent" title="Hardware-attested AMD SEV-SNP enclave">AMD SEV-SNP</span>"#
    } else {
        r#"<span class="pill">Dedicated Node</span>"#
    };

    let invite_badge = if invite_only {
        r#"<span class="pill pill-warn">Invite only</span>"#
    } else {
        r#"<span class="pill">Open chat</span>"#
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="arblarg-domain" content="{domain_esc}" />
  <meta name="arblarg-invite" content="{invite_esc}" />
  <meta name="arblarg-invite-only" content="{invite_only}" />
  <title>{title} · Arblarg Chat</title>
  <link rel="stylesheet" href="/_arblarg/theme.css" />
  <link rel="stylesheet" href="/_arblarg/chat.css" />
</head>
<body class="chat-body">
  <div class="chat-shell">
    <header class="chat-topbar">
      <div class="chat-brand">
        {logo_html}
        <div class="chat-brand-text">
          <div class="chat-title-row">
            <h1 class="chat-title">{title}</h1>
            {sev_badge}
            {invite_badge}
          </div>
          <p class="chat-subtitle">{domain_esc}{tagline_sep}{tagline}</p>
        </div>
      </div>
      <div class="chat-topbar-actions">
        <span id="ws-status" class="status-pill" data-state="connecting">Connecting...</span>
        <a class="btn-outline" href="{elektrine_join_url}" target="_blank" rel="noopener noreferrer">Open in Elektrine ↗</a>
      </div>
    </header>

    {banner_html}

    <div class="chat-layout">
      <aside class="channel-rail" aria-label="Channels">
        <div class="rail-header">
          <span class="rail-label">Channels</span>
          <span id="member-count" class="rail-count"></span>
        </div>
        <ul id="channel-list" class="channel-list"></ul>
      </aside>

      <main class="chat-main">
        <div class="room-header">
          <div class="room-header-left">
            <h2 id="active-room-name" class="room-name">#general</h2>
            <p id="active-room-topic" class="room-topic"></p>
          </div>
        </div>

        <div id="message-list" class="message-list" role="log" aria-live="polite"></div>

        <div id="chat-error" class="chat-error" role="alert" hidden></div>

        <section id="join-bar" class="join-bar" aria-label="Join chat as guest">
          <form id="join-form" class="join-form">
            <div class="join-fields">
              <label class="field-group">
                <span class="field-label">Pick a handle to chat</span>
                <input
                  id="handle-input"
                  name="handle"
                  type="text"
                  minlength="2"
                  maxlength="24"
                  pattern="[a-zA-Z0-9][a-zA-Z0-9_-]{{1,23}}"
                  placeholder="your-handle"
                  autocomplete="username"
                  required
                />
              </label>
              <label id="invite-field" class="field-group" hidden>
                <span class="field-label">Invite code</span>
                <input
                  id="invite-input"
                  name="invite_code"
                  type="text"
                  maxlength="64"
                  placeholder="Invite code"
                  autocomplete="off"
                />
              </label>
              <button id="join-submit" type="submit" class="btn">Join Chat</button>
            </div>
            <p class="join-hint">No Elektrine account required. Your handle is stored locally on this node as <code>@handle@{domain_esc}</code>.</p>
          </form>
        </section>

        <section id="composer-bar" class="composer-bar" hidden>
          <div class="identity-row">
            <span class="identity-text">Chatting as <code id="guest-actor"></code></span>
            <button id="sign-out-btn" type="button" class="link-btn">Change handle</button>
          </div>
          <form id="message-form" class="message-form">
            <textarea
              id="message-input"
              rows="1"
              maxlength="4000"
              placeholder="Write a message..."
              required
            ></textarea>
            <button id="send-submit" type="submit" class="btn">Send</button>
          </form>
        </section>
      </main>
    </div>
  </div>
  <script src="/_arblarg/chat.js" defer></script>
</body>
</html>
"#,
        tagline_sep = if theme.tagline.trim().is_empty() {
            ""
        } else {
            " · "
        },
    )
}

pub const ARBLARG_CHAT_CSS: &str = r#"
* { box-sizing: border-box; }
html, body.chat-body {
  margin: 0;
  padding: 0;
  height: 100%;
  background: var(--elk-bg, #0b0d12);
  color: var(--elk-text, #f3f4f6);
  font-family: var(--elk-font, system-ui, -apple-system, sans-serif);
}
.chat-shell {
  display: flex;
  flex-direction: column;
  height: 100dvh;
  max-width: 1120px;
  margin: 0 auto;
  border-left: 1px solid var(--elk-border);
  border-right: 1px solid var(--elk-border);
  background: var(--elk-bg);
}
.chat-topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  padding: 0.85rem 1rem;
  border-bottom: 1px solid var(--elk-border);
  background: var(--elk-surface);
}
.chat-brand {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  min-width: 0;
}
.node-logo {
  width: 36px;
  height: 36px;
  border-radius: var(--elk-radius, 8px);
  object-fit: cover;
  border: 1px solid var(--elk-border);
  flex-shrink: 0;
}
.chat-brand-text { min-width: 0; }
.chat-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
}
.chat-title {
  margin: 0;
  font-size: 1rem;
  font-weight: 600;
  line-height: 1.25;
}
.chat-subtitle {
  margin: 0.15rem 0 0;
  font-size: 0.78rem;
  color: var(--elk-muted);
  font-family: var(--elk-mono);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.chat-topbar-actions {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-shrink: 0;
}
.pill, .status-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  font-family: var(--elk-mono);
  font-size: 0.68rem;
  padding: 0.18rem 0.48rem;
  border-radius: var(--elk-radius, 6px);
  border: 1px solid var(--elk-border);
  color: var(--elk-muted);
  background: var(--elk-bg);
}
.pill-accent {
  border-color: var(--elk-accent);
  color: var(--elk-accent);
}
.pill-warn {
  border-color: #d97706;
  color: #f59e0b;
}
.status-pill[data-state="live"] {
  border-color: #16a34a;
  color: #22c55e;
}
.status-pill[data-state="offline"] {
  border-color: #dc2626;
  color: #ef4444;
}
.btn-outline {
  display: inline-flex;
  align-items: center;
  font-size: 0.78rem;
  padding: 0.35rem 0.7rem;
  border-radius: var(--elk-radius, 6px);
  border: 1px solid var(--elk-border);
  color: var(--elk-text);
  text-decoration: none;
  background: var(--elk-bg);
}
.btn-outline:hover {
  border-color: var(--elk-accent);
  color: var(--elk-accent);
}
.node-banner-wrap {
  max-height: 110px;
  overflow: hidden;
  border-bottom: 1px solid var(--elk-border);
}
.node-banner {
  width: 100%;
  height: 110px;
  object-fit: cover;
  display: block;
}
.chat-layout {
  display: flex;
  flex: 1;
  min-height: 0;
}
.channel-rail {
  width: 220px;
  flex-shrink: 0;
  border-right: 1px solid var(--elk-border);
  background: var(--elk-surface);
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.rail-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.65rem 0.85rem;
  border-bottom: 1px solid var(--elk-border);
  font-family: var(--elk-mono);
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--elk-muted);
}
.channel-list {
  list-style: none;
  margin: 0;
  padding: 0.45rem;
  overflow-y: auto;
  flex: 1;
}
.channel-item { margin-bottom: 0.2rem; }
.channel-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.4rem;
  padding: 0.45rem 0.6rem;
  border: 1px solid transparent;
  border-radius: var(--elk-radius, 6px);
  background: transparent;
  color: var(--elk-muted);
  font-family: var(--elk-mono);
  font-size: 0.82rem;
  text-align: left;
  cursor: pointer;
}
.channel-btn:hover {
  background: var(--elk-bg);
  color: var(--elk-text);
}
.channel-btn[aria-current="true"] {
  background: var(--elk-bg);
  border-color: var(--elk-accent);
  color: var(--elk-text);
  font-weight: 600;
}
.unread-badge {
  font-size: 0.68rem;
  padding: 0.05rem 0.38rem;
  border-radius: var(--elk-radius, 0px);
  background: var(--elk-accent);
  color: var(--elk-accent-ink);
}
.chat-main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.room-header {
  padding: 0.65rem 1rem;
  border-bottom: 1px solid var(--elk-border);
  background: var(--elk-surface);
}
.room-name {
  margin: 0;
  font-family: var(--elk-mono);
  font-size: 0.92rem;
}
.room-topic {
  margin: 0.15rem 0 0;
  font-size: 0.78rem;
  color: var(--elk-muted);
}
.message-list {
  flex: 1;
  overflow-y: auto;
  padding: 0.85rem 1rem;
  display: flex;
  flex-direction: column;
  gap: 0.65rem;
}
.msg-empty {
  margin: auto;
  text-align: center;
  color: var(--elk-muted);
  font-size: 0.88rem;
}
.msg-row {
  padding: 0.55rem 0.75rem;
  border-radius: var(--elk-radius, 6px);
  border: 1px solid var(--elk-border);
  background: var(--elk-surface);
}
.msg-meta {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 0.5rem;
  margin-bottom: 0.25rem;
}
.msg-actor {
  font-family: var(--elk-mono);
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--elk-accent);
  overflow-wrap: anywhere;
}
.msg-time {
  font-family: var(--elk-mono);
  font-size: 0.7rem;
  color: var(--elk-faint);
  flex-shrink: 0;
}
.msg-body {
  margin: 0;
  font-size: 0.9rem;
  line-height: 1.45;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.chat-error {
  margin: 0 1rem 0.5rem;
  padding: 0.5rem 0.75rem;
  border-radius: var(--elk-radius, 6px);
  border: 1px solid #dc2626;
  background: rgba(220, 38, 38, 0.12);
  color: #fca5a5;
  font-size: 0.82rem;
}
.join-bar, .composer-bar {
  padding: 0.75rem 1rem;
  border-top: 1px solid var(--elk-border);
  background: var(--elk-surface);
}
.join-fields {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 0.6rem;
}
.field-group {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  flex: 1 1 160px;
}
.field-label {
  font-size: 0.72rem;
  color: var(--elk-muted);
}
.join-fields input, .message-form textarea {
  width: 100%;
  padding: 0.5rem 0.65rem;
  border-radius: var(--elk-radius, 6px);
  border: 1px solid var(--elk-border);
  background: var(--elk-bg);
  color: var(--elk-text);
  font-family: inherit;
  font-size: 0.88rem;
}
.join-fields input:focus, .message-form textarea:focus {
  outline: none;
  border-color: var(--elk-accent);
}
.join-hint {
  margin: 0.5rem 0 0;
  font-size: 0.75rem;
  color: var(--elk-muted);
}
.identity-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  margin-bottom: 0.45rem;
  font-size: 0.76rem;
  color: var(--elk-muted);
}
.link-btn {
  border: none;
  background: transparent;
  color: var(--elk-muted);
  font-size: 0.75rem;
  text-decoration: underline;
  cursor: pointer;
  padding: 0;
}
.link-btn:hover { color: var(--elk-accent); }
.message-form {
  display: flex;
  align-items: flex-end;
  gap: 0.5rem;
}
.message-form textarea {
  resize: none;
  min-height: 2.35rem;
  max-height: 7rem;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--elk-accent);
  color: var(--elk-accent-ink);
  border: 1px solid var(--elk-accent);
  border-radius: var(--elk-radius, 6px);
  padding: 0.5rem 0.95rem;
  font-size: 0.85rem;
  font-weight: 600;
  cursor: pointer;
  flex-shrink: 0;
}
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
@media (max-width: 720px) {
  .chat-layout { flex-direction: column; }
  .channel-rail {
    width: 100%;
    border-right: none;
    border-bottom: 1px solid var(--elk-border);
  }
  .rail-header { display: none; }
  .channel-list {
    display: flex;
    gap: 0.35rem;
    padding: 0.45rem 0.75rem;
    overflow-x: auto;
  }
  .channel-item { margin: 0; flex-shrink: 0; }
  .channel-btn { width: auto; white-space: nowrap; }
}
"#;

pub const ARBLARG_CHAT_JS: &str = r##"(() => {
  const domainMeta = document.querySelector('meta[name="arblarg-domain"]');
  const inviteMeta = document.querySelector('meta[name="arblarg-invite"]');
  const inviteOnlyMeta = document.querySelector('meta[name="arblarg-invite-only"]');

  const domain = (domainMeta && domainMeta.content) || window.location.hostname;
  const prefillInvite = (inviteMeta && inviteMeta.content) || "";
  let inviteOnly = (inviteOnlyMeta && inviteOnlyMeta.content) === "true";

  const storageKey = "arblarg_guest_session:" + domain;
  let session = loadSession();
  let channels = [];
  let activeChannel = "general";
  let eventsByChannel = new Map();
  let seenEventIds = new Set();
  let unreadByChannel = new Map();
  let ws = null;
  let reconnectTimer = null;

  const els = {
    status: document.getElementById("ws-status"),
    memberCount: document.getElementById("member-count"),
    channelList: document.getElementById("channel-list"),
    roomName: document.getElementById("active-room-name"),
    roomTopic: document.getElementById("active-room-topic"),
    messageList: document.getElementById("message-list"),
    error: document.getElementById("chat-error"),
    joinBar: document.getElementById("join-bar"),
    joinForm: document.getElementById("join-form"),
    handleInput: document.getElementById("handle-input"),
    inviteField: document.getElementById("invite-field"),
    inviteInput: document.getElementById("invite-input"),
    joinSubmit: document.getElementById("join-submit"),
    composerBar: document.getElementById("composer-bar"),
    guestActor: document.getElementById("guest-actor"),
    signOutBtn: document.getElementById("sign-out-btn"),
    messageForm: document.getElementById("message-form"),
    messageInput: document.getElementById("message-input"),
    sendSubmit: document.getElementById("send-submit"),
  };

  function loadSession() {
    try {
      const raw = window.localStorage.getItem(storageKey);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.handle === "string" && typeof parsed.token === "string") {
        return parsed;
      }
    } catch (_) {}
    return null;
  }

  function saveSession(next) {
    session = next;
    try {
      if (next) {
        window.localStorage.setItem(storageKey, JSON.stringify(next));
      } else {
        window.localStorage.removeItem(storageKey);
      }
    } catch (_) {}
    syncAuthUi();
  }

  function showError(msg) {
    if (!els.error) return;
    if (!msg) {
      els.error.hidden = true;
      els.error.textContent = "";
      return;
    }
    els.error.textContent = msg;
    els.error.hidden = false;
  }

  function setStatus(state, label) {
    if (!els.status) return;
    els.status.dataset.state = state;
    els.status.textContent = label;
  }

  function syncAuthUi() {
    if (els.inviteField) {
      els.inviteField.hidden = !inviteOnly && !prefillInvite;
    }
    if (els.inviteInput && prefillInvite && !els.inviteInput.value) {
      els.inviteInput.value = prefillInvite;
    }
    if (session) {
      els.joinBar.hidden = true;
      els.composerBar.hidden = false;
      els.guestActor.textContent = "@" + session.handle + "@" + domain;
    } else {
      els.joinBar.hidden = false;
      els.composerBar.hidden = true;
    }
  }

  function formatTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }

  function ingestEvent(ev, isLive) {
    if (!ev || !ev.event_id || seenEventIds.has(ev.event_id)) return false;
    if (ev.event_type && ev.event_type !== "message.create") return false;
    seenEventIds.add(ev.event_id);
    const room = ev.stream_id || (ev.payload && ev.payload.room_id) || "general";
    if (!eventsByChannel.has(room)) eventsByChannel.set(room, []);
    eventsByChannel.get(room).push(ev);
    if (isLive && room !== activeChannel) {
      unreadByChannel.set(room, (unreadByChannel.get(room) || 0) + 1);
      renderChannels();
    }
    if (room === activeChannel) {
      appendMessageNode(ev);
      els.messageList.scrollTop = els.messageList.scrollHeight;
    }
    return true;
  }

  function renderChannels() {
    els.channelList.textContent = "";
    for (const ch of channels) {
      const li = document.createElement("li");
      li.className = "channel-item";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "channel-btn";
      btn.setAttribute("aria-current", ch.id === activeChannel ? "true" : "false");

      const nameSpan = document.createElement("span");
      nameSpan.textContent = "#" + (ch.name || ch.id);
      btn.appendChild(nameSpan);

      const unread = unreadByChannel.get(ch.id) || 0;
      if (unread > 0) {
        const badge = document.createElement("span");
        badge.className = "unread-badge";
        badge.textContent = String(unread);
        btn.appendChild(badge);
      }

      btn.addEventListener("click", () => selectChannel(ch.id));
      li.appendChild(btn);
      els.channelList.appendChild(li);
    }
  }

  function selectChannel(channelId) {
    activeChannel = channelId;
    unreadByChannel.delete(channelId);
    const ch = channels.find((c) => c.id === channelId);
    els.roomName.textContent = "#" + ((ch && ch.name) || channelId);
    els.roomTopic.textContent = (ch && ch.topic) || "";
    renderChannels();
    renderMessages();
  }

  function appendMessageNode(ev) {
    const empty = els.messageList.querySelector(".msg-empty");
    if (empty) empty.remove();

    const row = document.createElement("article");
    row.className = "msg-row";
    if (ev.event_id) row.dataset.eventId = ev.event_id;

    const meta = document.createElement("div");
    meta.className = "msg-meta";

    const actor = document.createElement("span");
    actor.className = "msg-actor";
    const rawActor = (ev.payload && ev.payload.actor) || ("member@" + (ev.origin_domain || domain));
    actor.textContent = rawActor.startsWith("@") ? rawActor : "@" + rawActor;

    const time = document.createElement("span");
    time.className = "msg-time";
    time.textContent = formatTime(ev.sent_at);

    meta.appendChild(actor);
    meta.appendChild(time);

    const body = document.createElement("p");
    body.className = "msg-body";
    body.textContent = (ev.payload && ev.payload.body) || "";

    row.appendChild(meta);
    row.appendChild(body);
    els.messageList.appendChild(row);
  }

  function renderMessages() {
    els.messageList.textContent = "";
    const list = eventsByChannel.get(activeChannel) || [];
    if (list.length === 0) {
      const p = document.createElement("p");
      p.className = "msg-empty";
      p.textContent = "No messages in #" + activeChannel + " yet.";
      els.messageList.appendChild(p);
      return;
    }
    for (const ev of list) {
      appendMessageNode(ev);
    }
    els.messageList.scrollTop = els.messageList.scrollHeight;
  }

  async function maybeGenerateEd25519Pubkey() {
    try {
      if (!window.crypto || !window.crypto.subtle) return null;
      const kp = await window.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      const raw = new Uint8Array(await window.crypto.subtle.exportKey("raw", kp.publicKey));
      let bin = "";
      for (let i = 0; i < raw.length; i++) bin += String.fromCharCode(raw[i]);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    } catch (_) {
      return null;
    }
  }

  async function bootstrap() {
    syncAuthUi();
    try {
      const resp = await fetch("/_arblarg/guest/info", { headers: { Accept: "application/json" } });
      if (!resp.ok) throw new Error("Failed to load node info");
      const data = await resp.json();
      inviteOnly = Boolean(data.invite_only);
      channels = Array.isArray(data.channels) && data.channels.length > 0
        ? data.channels
        : [{ id: "general", name: "general", topic: "" }];
      if (els.memberCount && typeof data.member_count === "number") {
        els.memberCount.textContent = data.member_count > 0 ? data.member_count + " local" : "";
      }
      if (!channels.some((c) => c.id === activeChannel)) {
        activeChannel = channels[0].id;
      }
      if (Array.isArray(data.events)) {
        for (const ev of data.events) ingestEvent(ev, false);
      }
      syncAuthUi();
      selectChannel(activeChannel);
    } catch (err) {
      showError(err.message || "Could not load chat state.");
    }
    connectWs();
  }

  function connectWs() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = proto + "//" + window.location.host + "/_arblarg/client-ws";
    setStatus("connecting", "Connecting...");
    try {
      ws = new WebSocket(url);
    } catch (_) {
      setStatus("offline", "Offline");
      scheduleReconnect();
      return;
    }

    ws.addEventListener("open", () => {
      setStatus("live", "Live");
    });

    ws.addEventListener("message", (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.op === "hello" && Array.isArray(msg.events)) {
          for (const ev of msg.events) ingestEvent(ev, false);
        } else if (msg.op === "event" && msg.event) {
          ingestEvent(msg.event, true);
        } else if (msg.op === "delete" && msg.event_id) {
          for (const [room, list] of eventsByChannel.entries()) {
            const next = list.filter((e) => e.event_id !== msg.event_id);
            if (next.length !== list.length) eventsByChannel.set(room, next);
          }
          const node = els.messageList.querySelector('[data-event-id="' + CSS.escape(msg.event_id) + '"]');
          if (node) node.remove();
        }
      } catch (_) {}
    });

    ws.addEventListener("close", () => {
      setStatus("offline", "Reconnecting...");
      scheduleReconnect();
    });

    ws.addEventListener("error", () => {
      setStatus("offline", "Offline");
    });
  }

  function scheduleReconnect() {
    if (reconnectTimer) return;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectWs();
    }, 3000);
  }

  els.joinForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const handle = (els.handleInput.value || "").trim();
    const inviteCode = (els.inviteInput.value || "").trim();
    if (!handle) return;

    els.joinSubmit.disabled = true;
    try {
      const publicKeyB64 = await maybeGenerateEd25519Pubkey();
      const payload = { handle };
      if (inviteCode) payload.invite_code = inviteCode;
      if (publicKeyB64) payload.public_key_b64 = publicKeyB64;

      const resp = await fetch("/_arblarg/guest/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data.ok) {
        const errMap = {
          invalid_handle: "Use 2 to 24 letters, numbers, hyphens, or underscores.",
          handle_taken: "That handle is already taken on this node.",
          invite_required: "This node requires a valid invite code.",
          banned: "That handle is banned on this node.",
          rate_limited: "Too many registrations right now. Wait a moment and try again.",
        };
        showError(errMap[data.error] || "Could not join chat.");
        return;
      }
      saveSession({ handle: data.handle, token: data.token });
      els.messageInput.focus();
    } catch (_) {
      showError("Network error while joining chat.");
    } finally {
      els.joinSubmit.disabled = false;
    }
  });

  els.signOutBtn.addEventListener("click", () => {
    saveSession(null);
    showError("");
    els.handleInput.focus();
  });

  els.messageInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      els.messageForm.requestSubmit();
    }
  });

  els.messageForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    if (!session) return;
    const body = (els.messageInput.value || "").trim();
    if (!body) return;

    els.sendSubmit.disabled = true;
    try {
      const resp = await fetch("/_arblarg/guest/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + session.token,
        },
        body: JSON.stringify({ room_id: activeChannel, body }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data.ok) {
        if (resp.status === 401) {
          saveSession(null);
          showError("Your local session expired. Pick a handle to rejoin.");
          return;
        }
        const errMap = {
          banned: "You are banned from posting on this node.",
          rate_limited: "Slow down a little before sending another message.",
          private_channel: "That channel is private.",
          channel_not_found: "Channel not found.",
          event_body_too_large: "Message is too long.",
        };
        showError(errMap[data.error] || "Could not send message.");
        return;
      }
      if (data.event) ingestEvent(data.event, true);
      els.messageInput.value = "";
      els.messageInput.focus();
    } catch (_) {
      showError("Network error while sending message.");
    } finally {
      els.sendSubmit.disabled = false;
    }
  });

  bootstrap();
})();
"##;

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
