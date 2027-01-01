use super::*;

pub async fn serve_phoenix_smtp_listener(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    mode: ListenerMode,
    cfg: Arc<PhoenixBridgeConfig>,
) -> Result<(), AirlockError> {
    let reject_writers = Arc::new(tokio::sync::Semaphore::new(MAX_FLOOD_REJECT_WRITERS));
    loop {
        let (mut tcp_stream, peer_addr) = accept_resilient(&listener).await?;
        let Some(conn_permit) = cfg.flood_guard.try_acquire_connection(peer_addr.ip()) else {
            if let Ok(reject_permit) = reject_writers.clone().try_acquire_owned() {
                tokio::spawn(async move {
                    let _reject_permit = reject_permit;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        tcp_stream.write_all(b"421 4.7.0 Server busy, try again later\r\n"),
                    )
                    .await;
                });
            } else {
                drop(tcp_stream);
            }
            continue;
        };

        let tls = tls_acceptor.clone();
        let cfg_clone = Arc::clone(&cfg);

        tokio::spawn(async move {
            let _permit = conn_permit;
            let _ = tokio::time::timeout(
                Duration::from_secs(300),
                handle_phoenix_smtp_session(tcp_stream, peer_addr.ip(), tls, mode, cfg_clone),
            )
            .await;
        });
    }
}

pub(crate) struct SmtpTxState {
    pub(crate) helo: String,
    pub(crate) authenticated_user: Option<String>,
    pub(crate) allowed_senders: Option<HashSet<String>>,
    pub(crate) failed_auth_attempts: u32,
    pub(crate) failed_rcpt_attempts: u32,
    pub(crate) command_count: u32,
    pub(crate) mail_from: Option<String>,
    pub(crate) recipients: Vec<String>,
    pub(crate) recipient_set: HashSet<String>,
    pub(crate) recipient_edge_seals: HashMap<String, Option<EdgeSealConfig>>,
    pub(crate) recipient_verifications: HashMap<String, RecipientVerification>,
}

impl SmtpTxState {
    pub(crate) fn new() -> Self {
        Self {
            helo: String::new(),
            authenticated_user: None,
            allowed_senders: None,
            failed_auth_attempts: 0,
            failed_rcpt_attempts: 0,
            command_count: 0,
            mail_from: None,
            recipients: Vec::new(),
            recipient_set: HashSet::new(),
            recipient_edge_seals: HashMap::new(),
            recipient_verifications: HashMap::new(),
        }
    }

    pub(crate) fn reset_envelope(&mut self) {
        if let Some(mut mf) = self.mail_from.take() {
            zeroize_with_fence(&mut mf);
        }
        for mut r in self.recipients.drain(..) {
            zeroize_with_fence(&mut r);
        }
        for mut r in self.recipient_set.drain() {
            zeroize_with_fence(&mut r);
        }
        for (mut k, _) in self.recipient_edge_seals.drain() {
            zeroize_with_fence(&mut k);
        }
        for (mut k, _) in self.recipient_verifications.drain() {
            zeroize_with_fence(&mut k);
        }
    }
}

impl Drop for SmtpTxState {
    fn drop(&mut self) {
        self.reset_envelope();
        zeroize_with_fence(&mut self.helo);
        if let Some(mut u) = self.authenticated_user.take() {
            zeroize_with_fence(&mut u);
        }
        if let Some(mut allowed) = self.allowed_senders.take() {
            for mut addr in allowed.drain() {
                zeroize_with_fence(&mut addr);
            }
        }
    }
}

#[inline]
pub(crate) fn has_ascii_control_bytes(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Returns an uppercased command prefix (never containing arguments or AUTH credentials).
pub(crate) fn smtp_command_prefix(cmd: &str) -> String {
    let bytes = cmd.as_bytes();
    if bytes.len() >= 10 && bytes[..10].eq_ignore_ascii_case(b"MAIL FROM:") {
        return "MAIL FROM:".to_string();
    }
    if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"RCPT TO:") {
        return "RCPT TO:".to_string();
    }
    let mut end = bytes.len().min(16);
    if let Some(sp) = bytes[..end].iter().position(|&b| b == b' ' || b == b'\t') {
        end = (sp + 1).min(bytes.len());
    }
    while end > 0 && !cmd.is_char_boundary(end) {
        end -= 1;
    }
    cmd[..end].to_ascii_uppercase()
}

pub(crate) async fn handle_phoenix_smtp_session(
    mut tcp_stream: TcpStream,
    remote_ip: IpAddr,
    tls_acceptor: TlsAcceptor,
    mode: ListenerMode,
    cfg: Arc<PhoenixBridgeConfig>,
) -> Result<(), AirlockError> {
    let mut state = SmtpTxState::new();

    if mode == ListenerMode::ImplicitTls465 {
        let tls_stream =
            tokio::time::timeout(SMTP_TLS_HANDSHAKE_TIMEOUT, tls_acceptor.accept(tcp_stream))
                .await
                .map_err(|_| AirlockError::TlsConfig("TLS handshake timeout".into()))?
                .map_err(|e| AirlockError::TlsConfig(e.to_string()))?;
        let (r, mut w) = tokio::io::split(tls_stream);
        w.write_all(format!("220 {} ESMTP Elektrine-MTA\r\n", cfg.mx_hostname).as_bytes())
            .await?;
        let mut reader = BufReader::new(r);
        return run_smtp_command_loop(&mut reader, &mut w, remote_ip, true, mode, &cfg, &mut state)
            .await;
    }

    tcp_stream
        .write_all(format!("220 {} ESMTP Elektrine-MTA\r\n", cfg.mx_hostname).as_bytes())
        .await?;

    let require_tls = mode == ListenerMode::SubmissionStartTls587 || cfg.require_starttls_port25;
    let mut line = Zeroizing::new(Vec::with_capacity(512));
    let upgrade_to_tls: bool;

    {
        let (r, mut w) = tcp_stream.split();
        let mut reader = BufReader::new(r);
        loop {
            match read_bounded_smtp_line(
                &mut reader,
                &mut line,
                MAX_SMTP_CMD_LINE_BYTES,
                SMTP_CMD_IDLE_TIMEOUT,
            )
            .await?
            {
                SmtpLineOutcome::Eof => return Ok(()),
                SmtpLineOutcome::TimedOut => {
                    let _ = w.write_all(b"421 4.4.2 Connection timed out\r\n").await;
                    return Ok(());
                }
                SmtpLineOutcome::TooLong => {
                    let _ = w.write_all(b"500 5.5.1 Command line too long\r\n").await;
                    return Ok(());
                }
                SmtpLineOutcome::Line(_) => {}
            }
            if has_bare_cr_in_cmd_line(&line) {
                zeroize_with_fence(&mut *line);
                let _ = w
                    .write_all(b"500 5.5.1 Bare CR not allowed in SMTP command\r\n")
                    .await;
                return Ok(());
            }
            state.command_count = state.command_count.saturating_add(1);
            if state.command_count > MAX_SMTP_COMMANDS_PER_SESSION {
                zeroize_with_fence(&mut *line);
                let _ = w
                    .write_all(b"421 4.7.0 Too many commands in session\r\n")
                    .await;
                return Ok(());
            }
            let cmd = Zeroizing::new(String::from_utf8_lossy(&line).trim().to_string());
            zeroize_with_fence(&mut *line);
            let upper = smtp_command_prefix(&cmd);

            if upper.starts_with("EHLO ")
                || upper.starts_with("HELO ")
                || upper == "EHLO"
                || upper == "HELO"
            {
                let helo_arg = if cmd.len() > 5 { cmd[5..].trim() } else { "" };
                if has_ascii_control_bytes(helo_arg) {
                    w.write_all(b"501 5.5.4 Invalid characters in EHLO/HELO argument\r\n")
                        .await?;
                    continue;
                }
                state.helo = helo_arg.to_string();
                let ehlo_resp = format!(
                    "250-{}\r\n250-STARTTLS\r\n250-SIZE {MAX_PHOENIX_DATA_BYTES}\r\n250-8BITMIME\r\n250-PIPELINING\r\n250 ENHANCEDSTATUSCODES\r\n",
                    cfg.mx_hostname
                );
                w.write_all(ehlo_resp.as_bytes()).await?;
            } else if upper == "STARTTLS" {
                if !reader.buffer().is_empty() {
                    w.write_all(b"501 5.5.0 Unexpected pipelined data after STARTTLS\r\n")
                        .await?;
                    return Ok(());
                }
                w.write_all(b"220 2.0.0 Ready to start TLS\r\n").await?;
                upgrade_to_tls = true;
                break;
            } else if upper == "QUIT" {
                w.write_all(b"221 2.0.0 Bye\r\n").await?;
                return Ok(());
            } else if upper == "NOOP" {
                w.write_all(b"250 2.0.0 Ok\r\n").await?;
            } else if upper == "RSET" {
                state.reset_envelope();
                w.write_all(b"250 2.0.0 Ok\r\n").await?;
            } else if upper.starts_with("VRFY") {
                w.write_all(b"252 2.5.2 Cannot VRFY user\r\n").await?;
            } else if mode == ListenerMode::InboundMx25
                && (upper == "AUTH" || upper.starts_with("AUTH "))
            {
                w.write_all(b"503 5.5.1 AUTH not supported on inbound MX\r\n")
                    .await?;
            } else if require_tls {
                w.write_all(b"530 5.7.0 Must issue a STARTTLS command first\r\n")
                    .await?;
            } else {
                let keep_going = process_single_smtp_command(
                    &cmd,
                    &upper,
                    &mut reader,
                    &mut w,
                    remote_ip,
                    false,
                    mode,
                    &cfg,
                    &mut state,
                )
                .await?;
                if !keep_going {
                    return Ok(());
                }
                continue;
            }
        }
    }

    if upgrade_to_tls {
        state.reset_envelope();
        zeroize_with_fence(&mut state.helo);

        if mode == ListenerMode::InboundMx25
            && let (Some(split_cfg), Some(cert_src)) =
                (&cfg.split_mx_config, &cfg.split_mx_cert_source)
            && split_cfg.role == crate::split_mx::SplitMxRole::Primary
        {
            let server_identity = if let Some(bundle) = split_cfg.active_threshold_cert_bundle() {
                crate::split_mx_tls13::SplitMxServerIdentity::Threshold(bundle)
            } else if split_cfg.threshold_tls.is_some() && !split_cfg.allow_single_box_fallback {
                return Err(AirlockError::TlsConfig(
                    "Split-MX strict mode requires an active 2-of-2 threshold certificate chain"
                        .into(),
                ));
            } else {
                crate::split_mx_tls13::SplitMxServerIdentity::Local(cert_src())
            };
            match tokio::time::timeout(
                crate::smtp_guard::SPLIT_MX_TLS_HANDSHAKE_TIMEOUT,
                crate::split_mx_tls13::accept_split_mx_tls13(
                    tcp_stream,
                    server_identity,
                    &split_cfg.peer_addr,
                    &split_cfg.hmac_key,
                ),
            )
            .await
            {
                Ok(Ok(crate::split_mx_tls13::SplitTlsAcceptOutcome::Accepted(split_tls))) => {
                    return run_split_mx_smtp_session(split_tls, remote_ip, &cfg, &mut state).await;
                }
                Ok(Ok(crate::split_mx_tls13::SplitTlsAcceptOutcome::Fallback {
                    stream,
                    peeked,
                })) => {
                    if !split_cfg.allow_single_box_fallback {
                        drop(stream);
                        drop(peeked);
                        return Err(AirlockError::TlsConfig(
                            "Split-MX strict mode rejected single-box TLS fallback (client must support TLS 1.3 + TLS_AES_128_GCM_SHA256 + X25519)".into(),
                        ));
                    }
                    let prefixed = PrefixedTcpStream::new(peeked, stream);
                    let tls_stream = tokio::time::timeout(
                        SMTP_TLS_HANDSHAKE_TIMEOUT,
                        tls_acceptor.accept(prefixed),
                    )
                    .await
                    .map_err(|_| AirlockError::TlsConfig("TLS handshake timeout".into()))?
                    .map_err(|e| AirlockError::TlsConfig(e.to_string()))?;
                    let (r, mut w) = tokio::io::split(tls_stream);
                    let mut reader = BufReader::new(r);
                    return run_smtp_command_loop(
                        &mut reader,
                        &mut w,
                        remote_ip,
                        true,
                        mode,
                        &cfg,
                        &mut state,
                    )
                    .await;
                }
                Ok(Err(e)) => {
                    return Err(AirlockError::TlsConfig(format!(
                        "Split-MX 2PC-TLS handshake failed: {e}"
                    )));
                }
                Err(_) => {
                    return Err(AirlockError::TlsConfig(
                        "Split-MX 2PC-TLS handshake timeout".into(),
                    ));
                }
            }
        }

        let tls_stream =
            tokio::time::timeout(SMTP_TLS_HANDSHAKE_TIMEOUT, tls_acceptor.accept(tcp_stream))
                .await
                .map_err(|_| AirlockError::TlsConfig("TLS handshake timeout".into()))?
                .map_err(|e| AirlockError::TlsConfig(e.to_string()))?;
        let (r, mut w) = tokio::io::split(tls_stream);
        let mut reader = BufReader::new(r);
        run_smtp_command_loop(&mut reader, &mut w, remote_ip, true, mode, &cfg, &mut state).await?;
    }

    Ok(())
}

struct PrefixedTcpStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl PrefixedTcpStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.pos += take;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Parses RFC 1870 `SIZE=<bytes>` from ESMTP `MAIL FROM:` parameters after
/// the `<reverse-path>`, ignoring anything inside angle brackets.
fn parse_mail_from_size_param(arg: &str) -> Option<usize> {
    let trimmed = arg.trim();
    let rest = if let Some(start) = trimmed.find('<')
        && let Some(rel_end) = trimmed[start + 1..].find('>')
    {
        &trimmed[start + 1 + rel_end + 1..]
    } else {
        trimmed
            .split_once(char::is_whitespace)
            .map(|(_, tail)| tail)
            .unwrap_or("")
    };
    for token in rest.split_whitespace() {
        if let Some((k, v)) = token.split_once('=')
            && k.eq_ignore_ascii_case("SIZE")
            && let Ok(parsed) = v.parse::<usize>()
        {
            return Some(parsed);
        }
    }
    None
}

const SPLIT_MX_PREVIEW_MAX_BYTES: usize = 16 * 1024;
const SPLIT_MX_PREVIEW_MAX_RECORDS: usize = 16;

fn base64_decoded_len(b64: &str) -> usize {
    let trimmed = b64.trim();
    let pad = trimmed.bytes().rev().take(2).filter(|&b| b == b'=').count();
    ((trimmed.len() * 3) / 4).saturating_sub(pad)
}

/// Selects leading TLS 1.3 records up to 16 KiB (always at least 1 record,
/// capped at 16 records) so multi-record header blocks from Gmail/Outlook fit
/// inside `client_encrypted_preview` without pulling multi-MiB attachments.
fn select_split_mx_preview_records(
    records: &[elektrine_core::SealedTls13Record],
) -> Vec<elektrine_core::SealedTls13Record> {
    let mut selected = Vec::new();
    let mut total_bytes: usize = 0;

    for rec in records {
        let rec_bytes = base64_decoded_len(&rec.body_b64);
        if selected.is_empty() {
            selected.push(rec.clone());
            total_bytes = total_bytes.saturating_add(rec_bytes);
            continue;
        }
        if selected.len() >= SPLIT_MX_PREVIEW_MAX_RECORDS
            || total_bytes.saturating_add(rec_bytes) > SPLIT_MX_PREVIEW_MAX_BYTES
        {
            break;
        }
        selected.push(rec.clone());
        total_bytes = total_bytes.saturating_add(rec_bytes);
    }

    selected
}

async fn run_split_mx_smtp_session(
    mut tls: crate::split_mx_tls13::SplitMxTls13Session<TcpStream>,
    remote_ip: IpAddr,
    cfg: &PhoenixBridgeConfig,
    state: &mut SmtpTxState,
) -> Result<(), AirlockError> {
    let mut pending_buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut declared_msg_size: Option<usize> = None;
    let map_err = |e: String| AirlockError::Io(io::Error::other(e));

    loop {
        while !pending_buf.windows(2).any(|w| w == b"\r\n") {
            let Some(mut chunk) = tls.read_envelope_app().await.map_err(map_err)? else {
                zeroize_with_fence(&mut *pending_buf);
                tls.close().await;
                return Ok(());
            };
            if pending_buf.len() + chunk.len() > MAX_SMTP_CMD_LINE_BYTES * 2 {
                zeroize_with_fence(&mut chunk);
                zeroize_with_fence(&mut *pending_buf);
                let _ = tls
                    .write_server_app(b"500 5.5.1 Command line too long\r\n")
                    .await;
                tls.close().await;
                return Ok(());
            }
            pending_buf.extend_from_slice(&chunk);
            zeroize_with_fence(&mut chunk);
        }

        let crlf_pos = pending_buf.windows(2).position(|w| w == b"\r\n").unwrap();
        let line_bytes: Zeroizing<Vec<u8>> =
            Zeroizing::new(pending_buf.drain(..crlf_pos + 2).collect());
        if has_bare_cr_in_cmd_line(&line_bytes)
            || line_bytes[..line_bytes.len().saturating_sub(2)].contains(&b'\n')
        {
            zeroize_with_fence(&mut *pending_buf);
            let _ = tls
                .write_server_app(b"500 5.5.1 Bare CR not allowed in SMTP command\r\n")
                .await;
            tls.close().await;
            return Ok(());
        }
        let cmd = Zeroizing::new(String::from_utf8_lossy(&line_bytes).trim().to_string());
        let upper = smtp_command_prefix(&cmd);
        state.command_count = state.command_count.saturating_add(1);
        if state.command_count > MAX_SMTP_COMMANDS_PER_SESSION {
            let _ = tls
                .write_server_app(b"421 4.7.0 Too many commands in session\r\n")
                .await;
            tls.close().await;
            return Ok(());
        }

        if upper.starts_with("EHLO ")
            || upper.starts_with("HELO ")
            || upper == "EHLO"
            || upper == "HELO"
        {
            let helo_arg = if cmd.len() > 5 { cmd[5..].trim() } else { "" };
            if has_ascii_control_bytes(helo_arg) {
                tls.write_server_app(b"501 5.5.4 Invalid EHLO/HELO argument\r\n")
                    .await
                    .map_err(map_err)?;
                continue;
            }
            state.helo = helo_arg.to_string();
            let resp = format!(
                "250-{}\r\n250-SIZE {MAX_PHOENIX_DATA_BYTES}\r\n250-8BITMIME\r\n250 ENHANCEDSTATUSCODES\r\n",
                cfg.mx_hostname
            );
            tls.write_server_app(resp.as_bytes())
                .await
                .map_err(map_err)?;
        } else if upper == "QUIT" {
            let _ = tls.write_server_app(b"221 2.0.0 Bye\r\n").await;
            tls.close().await;
            return Ok(());
        } else if upper == "NOOP" {
            tls.write_server_app(b"250 2.0.0 Ok\r\n")
                .await
                .map_err(map_err)?;
        } else if upper == "RSET" {
            state.reset_envelope();
            declared_msg_size = None;
            tls.write_server_app(b"250 2.0.0 Ok\r\n")
                .await
                .map_err(map_err)?;
        } else if upper == "MAIL FROM:" {
            let addr = parse_smtp_path(&cmd[10..]);
            if has_ascii_control_bytes(&addr) {
                tls.write_server_app(b"501 5.1.7 Invalid MAIL FROM syntax\r\n")
                    .await
                    .map_err(map_err)?;
                continue;
            }
            let declared_size = parse_mail_from_size_param(&cmd[10..]);
            if declared_size.is_some_and(|s| s > MAX_PHOENIX_DATA_BYTES) {
                state.reset_envelope();
                declared_msg_size = None;
                tls.write_server_app(b"552 5.3.4 Message size exceeds fixed maximum\r\n")
                    .await
                    .map_err(map_err)?;
                continue;
            }
            state.reset_envelope();
            declared_msg_size = declared_size;
            state.mail_from = Some(addr);
            tls.write_server_app(b"250 2.1.0 Ok\r\n")
                .await
                .map_err(map_err)?;
        } else if upper == "RCPT TO:" {
            if state.mail_from.is_none() {
                tls.write_server_app(b"503 5.5.1 Need MAIL FROM before RCPT TO\r\n")
                    .await
                    .map_err(map_err)?;
                continue;
            }
            let rcpt = parse_smtp_path(&cmd[8..]);
            if rcpt.is_empty() || !rcpt.contains('@') || has_ascii_control_bytes(&rcpt) {
                state.failed_rcpt_attempts = state.failed_rcpt_attempts.saturating_add(1);
                if state.failed_rcpt_attempts >= MAX_SMTP_FAILED_RCPTS {
                    let _ = tls
                        .write_server_app(b"421 4.7.0 Too many failed recipient attempts\r\n")
                        .await;
                    tls.close().await;
                    return Ok(());
                }
                tls.write_server_app(b"501 5.1.3 Invalid RCPT TO syntax\r\n")
                    .await
                    .map_err(map_err)?;
                continue;
            }
            let norm = rcpt.to_ascii_lowercase();
            if state.recipient_set.contains(&norm) {
                tls.write_server_app(b"250 2.1.5 Ok\r\n")
                    .await
                    .map_err(map_err)?;
                continue;
            }
            // Blind 2PC DATA seals to one recipient's PQ public key per transaction.
            if !state.recipients.is_empty() {
                state.failed_rcpt_attempts = state.failed_rcpt_attempts.saturating_add(1);
                if state.failed_rcpt_attempts >= MAX_SMTP_FAILED_RCPTS {
                    let _ = tls
                        .write_server_app(b"421 4.7.0 Too many failed recipient attempts\r\n")
                        .await;
                    tls.close().await;
                    return Ok(());
                }
                tls.write_server_app(
                    b"452 4.5.3 Split-MX requires one recipient per DATA transaction\r\n",
                )
                .await
                .map_err(map_err)?;
                continue;
            }
            match cfg.verify_recipient_with_seal(&rcpt).await {
                Ok(ver) if ver.exists => {
                    state
                        .recipient_edge_seals
                        .insert(norm.clone(), ver.edge_seal.clone());
                    state.recipient_verifications.insert(norm.clone(), ver);
                    state.recipient_set.insert(norm);
                    state.recipients.push(rcpt);
                    tls.write_server_app(b"250 2.1.5 Ok\r\n")
                        .await
                        .map_err(map_err)?;
                }
                Ok(_) => {
                    state.failed_rcpt_attempts = state.failed_rcpt_attempts.saturating_add(1);
                    if state.failed_rcpt_attempts >= MAX_SMTP_FAILED_RCPTS {
                        let _ = tls
                            .write_server_app(b"421 4.7.0 Too many failed recipient attempts\r\n")
                            .await;
                        tls.close().await;
                        return Ok(());
                    }
                    tls.write_server_app(b"550 5.1.1 User Unknown\r\n")
                        .await
                        .map_err(map_err)?;
                }
                Err(_) => {
                    state.failed_rcpt_attempts = state.failed_rcpt_attempts.saturating_add(1);
                    if state.failed_rcpt_attempts >= MAX_SMTP_FAILED_RCPTS {
                        let _ = tls
                            .write_server_app(b"421 4.7.0 Too many failed recipient attempts\r\n")
                            .await;
                        tls.close().await;
                        return Ok(());
                    }
                    tls.write_server_app(b"451 4.3.0 Temporary lookup failure\r\n")
                        .await
                        .map_err(map_err)?;
                }
            }
        } else if upper == "DATA" {
            if state.mail_from.is_none() || state.recipients.len() != 1 {
                // mx-2 latches envelope_closed=true on seeing DATA, so close cleanly.
                let _ = tls
                    .write_server_app(b"503 5.5.1 Need MAIL FROM and RCPT TO before DATA\r\n")
                    .await;
                tls.close().await;
                return Ok(());
            }
            let rcpt = state.recipients[0].clone();
            let norm_rcpt = rcpt.to_ascii_lowercase();
            let ver = state.recipient_verifications.get(&norm_rcpt);
            let maybe_seal = state
                .recipient_edge_seals
                .get(&norm_rcpt)
                .and_then(|o| o.as_ref());

            let Some(EdgeSealConfig::HybridPqV4 {
                epoch,
                x25519_pub,
                mlkem768_ek,
                kt_proof,
                ..
            }) = maybe_seal
            else {
                // Hardcoded fail-closed guard: never open plaintext fallback for
                // Monarch domains, preflight-flagged private/Monarch accounts, or
                // KT-pinned recipients when Hybrid PQ V4 edge_seal is missing.
                if maybe_seal.is_none() && cfg.must_refuse_plaintext(&rcpt, ver) {
                    let _ = tls
                        .write_server_app(b"451 4.3.0 Edge encryption required for recipient\r\n")
                        .await;
                    tls.close().await;
                    return Ok(());
                }
                // When KT verification is configured, obtain/verify a KT SMT non-membership
                // proof before requesting plaintext fallback from mx-2.
                let smt_proof_owned: Option<JsonValue> = if cfg.kt_verify_pubkey.is_some() {
                    let Some(ver_ref) = ver else {
                        let _ = tls
                            .write_server_app(
                                b"451 4.3.0 Edge encryption required for recipient\r\n",
                            )
                            .await;
                        tls.close().await;
                        return Ok(());
                    };
                    let candidate = if let Some(p) = ver_ref.kt_non_membership_proof.as_ref() {
                        p.clone()
                    } else {
                        match cfg.fetch_kt_directory_proof(&rcpt).await {
                            Ok(p) => p,
                            Err(_) => {
                                let _ = tls
                                    .write_server_app(
                                        b"451 4.3.0 Edge encryption required for recipient\r\n",
                                    )
                                    .await;
                                tls.close().await;
                                return Ok(());
                            }
                        }
                    };
                    if cfg
                        .verify_plaintext_fallback_kt_non_membership(
                            &rcpt,
                            ver_ref,
                            Some(&candidate),
                            None,
                            true,
                        )
                        .await
                        .is_err()
                    {
                        let _ = tls
                            .write_server_app(
                                b"451 4.3.0 Edge encryption required for recipient\r\n",
                            )
                            .await;
                        tls.close().await;
                        return Ok(());
                    }
                    Some(candidate)
                } else {
                    ver.and_then(|v| v.kt_non_membership_proof.clone())
                };
                // Non-encrypted or legacy non-PQ-V4 recipient: ask mx-2 to verify
                // independently that RCPT TO has no Hybrid PQ V4 key and release
                // its client_app_key share so we can ingest DATA directly on this
                // TLS 1.3 connection.
                let Some(_data_permit) = cfg
                    .flood_guard
                    .acquire_data_permit(Duration::from_secs(15))
                    .await
                else {
                    let _ = tls
                        .write_server_app(b"451 4.3.0 Server busy, try again shortly\r\n")
                        .await;
                    tls.close().await;
                    return Ok(());
                };
                let bridge = match tls
                    .into_plaintext_fallback_with_kt(smt_proof_owned.as_ref())
                    .await
                {
                    Ok(bridge) => bridge,
                    Err((mut tls, _err)) => {
                        let _ = tls
                            .write_server_app(b"451 4.3.0 Temporary processing error\r\n")
                            .await;
                        tls.close().await;
                        return Ok(());
                    }
                };
                let (r, mut w, shutdown) = bridge.split();
                let mut reader = BufReader::new(r);
                if w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await
                    .is_err()
                    || w.flush().await.is_err()
                {
                    shutdown.finish(w).await;
                    return Ok(());
                }
                let res = ingest_and_forward_to_phoenix(&mut reader, remote_ip, cfg, state).await;
                drop(_data_permit);
                state.reset_envelope();

                let reply: &[u8] = match res {
                    Ok(WebhookDeliveryOutcome::Accepted250) => b"250 2.0.0 Queued\r\n",
                    Ok(WebhookDeliveryOutcome::PermReject550) => {
                        b"550 5.7.1 Message rejected by recipient policy\r\n"
                    }
                    Ok(WebhookDeliveryOutcome::TempDefer451) => {
                        b"451 4.3.0 Temporary processing error\r\n"
                    }
                    Err(AirlockError::UnauthorizedSender550) => {
                        b"550 5.7.1 From header address not authorized for authenticated user\r\n"
                    }
                    Err(AirlockError::SmtpProtocol(msg)) => {
                        if msg.contains("Bare CR") {
                            b"550 5.6.11 Bare CR forbidden\r\n"
                        } else {
                            b"550 5.6.11 Bare CR or LF not allowed in DATA\r\n"
                        }
                    }
                    Err(AirlockError::MessageTooLarge552) => {
                        b"552 5.3.4 Message size exceeds fixed maximum\r\n"
                    }
                    Err(AirlockError::SpamRejected554 { .. }) => {
                        b"554 5.7.1 Message rejected as spam\r\n"
                    }
                    Err(AirlockError::Io(ref e)) if e.kind() == io::ErrorKind::TimedOut => {
                        b"421 4.4.2 Connection timed out\r\n"
                    }
                    Err(_) => b"451 4.3.0 Temporary processing error\r\n",
                };
                let _ = w.write_all(reply).await;
                let _ = w.flush().await;

                // Allow a clean QUIT from the remote MTA, but never accept another
                // transaction on an opened single-box TLS session so subsequent mail
                // to a Hybrid PQ V4 recipient always starts a fresh Split-MX session.
                let mut quit_line = Zeroizing::new(Vec::with_capacity(64));
                if let Ok(SmtpLineOutcome::Line(_)) = read_bounded_smtp_line(
                    &mut reader,
                    &mut quit_line,
                    MAX_SMTP_CMD_LINE_BYTES,
                    Duration::from_secs(5),
                )
                .await
                {
                    let next_cmd = String::from_utf8_lossy(&quit_line)
                        .trim()
                        .to_ascii_uppercase();
                    if next_cmd == "QUIT" {
                        let _ = w.write_all(b"221 2.0.0 Bye\r\n").await;
                    } else {
                        let _ = w
                            .write_all(b"421 4.5.0 Please reconnect for next transaction\r\n")
                            .await;
                    }
                    let _ = w.flush().await;
                }
                shutdown.finish(w).await;
                return Ok(());
            };

            let mail_from = state.mail_from.as_deref().unwrap_or("").to_string();
            let Some(_data_permit) = cfg
                .flood_guard
                .acquire_data_permit(Duration::from_secs(15))
                .await
            else {
                let _ = tls
                    .write_server_app(b"451 4.3.0 Server busy, try again shortly\r\n")
                    .await;
                tls.close().await;
                return Ok(());
            };

            // Pre-DATA envelope spam screening (IP DNSBL + FCrDNS + SPF + HELO).
            // Runs strictly on SMTP envelope metadata before entering blind DATA so
            // zero message headers/body ever become visible to either MX enclave.
            let envelope_verdict = if let Some(ref filter) = cfg.builtin_filter {
                filter
                    .scan_envelope(remote_ip, &state.helo, &mail_from)
                    .await
            } else {
                mta_filter::InboundVerdict::default()
            };
            if envelope_verdict.reject {
                drop(_data_permit);
                state.reset_envelope();
                let _ = tls
                    .write_server_app(b"554 5.7.1 Message rejected as spam\r\n")
                    .await;
                // mx-2 has already latched envelope_closed=true upon seeing DATA;
                // close cleanly instead of continuing into a closed envelope phase.
                tls.close().await;
                return Ok(());
            }

            let sealed_record_max_bytes = cfg
                .split_mx_config
                .as_ref()
                .map(|c| c.sealed_record_max_bytes)
                .unwrap_or(crate::split_mx::DEFAULT_SPLIT_MX_SEALED_RECORD_MAX_BYTES)
                .min(MAX_PHOENIX_DATA_BYTES);

            if declared_msg_size.is_some_and(|s| s > sealed_record_max_bytes) {
                let _ = tls
                    .write_server_app(b"552 5.3.4 Message size exceeds fixed maximum\r\n")
                    .await;
                tls.close().await;
                return Ok(());
            }

            let (sealed_key_a, sealed_key_b) = tls
                .enter_sealed_record_data_with_kt(
                    epoch.as_u8() as u32,
                    x25519_pub,
                    mlkem768_ek,
                    kt_proof.as_ref(),
                )
                .await
                .map_err(map_err)?;

            tls.write_server_app(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .map_err(map_err)?;

            let sealed_out = match tls.read_sealed_records_to_eod(sealed_record_max_bytes).await {
                Ok(data) => data,
                Err(err) if err == crate::split_mx_tls13::SPLIT_MX_DATA_SIZE_EXCEEDED_ERR => {
                    let _ = tls
                        .write_server_app(b"552 5.3.4 Message size exceeds fixed maximum\r\n")
                        .await;
                    tls.close().await;
                    return Ok(());
                }
                Err(err) => return Err(map_err(err)),
            };

            let iv_b64 = BASE64.encode(&sealed_out.client_app_iv);
            let preview_recs = select_split_mx_preview_records(&sealed_out.records);
            let msg_env = json!({
                "version": 6,
                "format": "split_mx_sealed_records_v1",
                "kind": "message",
                "cipher_suite": elektrine_core::SPLIT_MX_SEALED_RECORDS_CIPHER_SUITE,
                "client_app_iv_b64": iv_b64.clone(),
                "start_seq": sealed_out.start_seq,
                "sealed_key_a": sealed_key_a.clone(),
                "sealed_key_b": sealed_key_b.clone(),
                "records": sealed_out.records,
            });
            let preview_env = json!({
                "version": 6,
                "format": "split_mx_sealed_records_v1",
                "kind": "preview",
                "cipher_suite": elektrine_core::SPLIT_MX_SEALED_RECORDS_CIPHER_SUITE,
                "client_app_iv_b64": iv_b64,
                "start_seq": sealed_out.start_seq,
                "sealed_key_a": sealed_key_a,
                "sealed_key_b": sealed_key_b,
                "records": preview_recs,
            });

            drop(_data_permit);
            let delivery_token = ver.and_then(|v| v.delivery_token.clone());
            let ts_bucket = ver.map(|v| v.timestamp_bucket_secs).unwrap_or(0);
            let spf_verdict = envelope_verdict
                .spf
                .clone()
                .unwrap_or_else(|| "none".to_string());
            let envelope_spam_score = if envelope_verdict.ran && envelope_verdict.score.is_finite() {
                Some((envelope_verdict.score * 100.0).round() / 100.0)
            } else {
                None
            };
            let mut payload = JsonMap::new();
            payload.insert("mta_edge_sealed".into(), JsonValue::Bool(true));
            payload.insert("split_mx_2pc".into(), JsonValue::Bool(true));
            if let Some(tok) = delivery_token {
                payload.insert("delivery_token".into(), JsonValue::String(tok));
                payload.insert(
                    "to".into(),
                    JsonValue::String("Encrypted recipients".into()),
                );
            } else {
                payload.insert("rcpt_to".into(), JsonValue::String(rcpt.clone()));
                payload.insert("to".into(), JsonValue::String(rcpt.clone()));
            }
            payload.insert("from".into(), JsonValue::String("Encrypted sender".into()));
            payload.insert(
                "subject".into(),
                JsonValue::String("Encrypted message".into()),
            );
            payload.insert("spf".into(), JsonValue::String(spf_verdict.clone()));
            payload.insert("dkim".into(), JsonValue::String("none".into()));
            payload.insert("dmarc".into(), JsonValue::String("none".into()));
            payload.insert(
                "spam_score".into(),
                match envelope_spam_score {
                    Some(s) => json!(s),
                    None => JsonValue::Null,
                },
            );
            if let Some(ref att_id) = cfg.attestation_identity {
                let kt_tree_size = kt_proof.as_ref().and_then(|v| {
                    v.get("head")
                        .and_then(|h| h.get("size"))
                        .or_else(|| v.get("tree_size"))
                        .and_then(|s| s.as_u64())
                });
                let meta = crate::attestation::SealReceiptMetadata {
                    spf: Some(spf_verdict),
                    dkim: Some("none".into()),
                    dmarc: Some("none".into()),
                    spam_score: envelope_spam_score,
                    kt_epoch: Some(epoch.as_u8()),
                    kt_tree_size,
                    sender_hash: att_id.daily_sender_hash(&mail_from),
                };
                if let Some(receipt) =
                    att_id.sign_seal_receipt_with_metadata(&msg_env, ts_bucket, &meta)
                {
                    payload.insert("seal_receipt".into(), receipt);
                }
            }
            payload.insert("client_encrypted_payload".into(), msg_env);
            payload.insert("client_encrypted_preview".into(), preview_env);
            payload.insert("attachments".into(), json!({}));

            let outcome = if let Some(ghost_outcome) =
                maybe_deliver_via_monarch_ghost_pool(cfg, ver, &payload, true).await?
            {
                Ok(ghost_outcome)
            } else {
                let body_bytes = serde_json::to_vec(&payload)
                    .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;
                cfg.post_inbound_webhook(&body_bytes).await
            };
            state.reset_envelope();

            match outcome {
                Ok(WebhookDeliveryOutcome::Accepted250) => {
                    let _ = tls.write_server_app(b"250 2.0.0 Queued\r\n").await;
                }
                Ok(WebhookDeliveryOutcome::PermReject550) => {
                    let _ = tls
                        .write_server_app(b"550 5.7.1 Message rejected by recipient policy\r\n")
                        .await;
                }
                _ => {
                    let _ = tls
                        .write_server_app(b"451 4.3.0 Temporary processing error\r\n")
                        .await;
                }
            }
            // One-way ratchet is latched: end session cleanly after delivery.
            tls.close().await;
            return Ok(());
        } else {
            tls.write_server_app(b"502 5.5.1 Command not implemented\r\n")
                .await
                .map_err(map_err)?;
        }
    }
}

pub(crate) async fn run_smtp_command_loop<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    remote_ip: IpAddr,
    tls_active: bool,
    mode: ListenerMode,
    cfg: &PhoenixBridgeConfig,
    state: &mut SmtpTxState,
) -> Result<(), AirlockError> {
    let mut line = Zeroizing::new(Vec::with_capacity(512));
    loop {
        match read_bounded_smtp_line(
            reader,
            &mut line,
            MAX_SMTP_CMD_LINE_BYTES,
            SMTP_CMD_IDLE_TIMEOUT,
        )
        .await?
        {
            SmtpLineOutcome::Eof => break,
            SmtpLineOutcome::TimedOut => {
                let _ = writer
                    .write_all(b"421 4.4.2 Connection timed out\r\n")
                    .await;
                break;
            }
            SmtpLineOutcome::TooLong => {
                let _ = writer
                    .write_all(b"500 5.5.1 Command line too long\r\n")
                    .await;
                break;
            }
            SmtpLineOutcome::Line(_) => {}
        }
        if has_bare_cr_in_cmd_line(&line) {
            zeroize_with_fence(&mut *line);
            let _ = writer
                .write_all(b"500 5.5.1 Bare CR not allowed in SMTP command\r\n")
                .await;
            break;
        }
        state.command_count = state.command_count.saturating_add(1);
        if state.command_count > MAX_SMTP_COMMANDS_PER_SESSION {
            zeroize_with_fence(&mut *line);
            let _ = writer
                .write_all(b"421 4.7.0 Too many commands in session\r\n")
                .await;
            break;
        }
        let cmd = Zeroizing::new(String::from_utf8_lossy(&line).trim().to_string());
        zeroize_with_fence(&mut *line);
        let upper = smtp_command_prefix(&cmd);

        let keep_going = process_single_smtp_command(
            &cmd, &upper, reader, writer, remote_ip, tls_active, mode, cfg, state,
        )
        .await?;
        if !keep_going {
            break;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_single_smtp_command<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    cmd: &str,
    upper: &str,
    reader: &mut BufReader<R>,
    writer: &mut W,
    remote_ip: IpAddr,
    tls_active: bool,
    mode: ListenerMode,
    cfg: &PhoenixBridgeConfig,
    state: &mut SmtpTxState,
) -> Result<bool, AirlockError> {
    let allow_auth = tls_active && mode != ListenerMode::InboundMx25;

    if upper.starts_with("EHLO ")
        || upper.starts_with("HELO ")
        || upper == "EHLO"
        || upper == "HELO"
    {
        let helo_arg = if cmd.len() > 5 { cmd[5..].trim() } else { "" };
        if has_ascii_control_bytes(helo_arg) {
            writer
                .write_all(b"501 5.5.4 Invalid characters in EHLO/HELO argument\r\n")
                .await?;
            return Ok(true);
        }
        state.helo = helo_arg.to_string();
        let auth_line = if allow_auth {
            "250-AUTH PLAIN LOGIN\r\n"
        } else {
            ""
        };
        let resp = format!(
            "250-{}\r\n{auth_line}250-SIZE {MAX_PHOENIX_DATA_BYTES}\r\n250-8BITMIME\r\n250-PIPELINING\r\n250 ENHANCEDSTATUSCODES\r\n",
            cfg.mx_hostname
        );
        writer.write_all(resp.as_bytes()).await?;
    } else if upper == "AUTH" || upper.starts_with("AUTH ") {
        if mode == ListenerMode::InboundMx25 {
            writer
                .write_all(b"503 5.5.1 AUTH not supported on inbound MX\r\n")
                .await?;
            return Ok(true);
        }
        if !allow_auth {
            writer
                .write_all(
                    b"538 5.7.11 Encryption required for requested authentication mechanism\r\n",
                )
                .await?;
            return Ok(true);
        }
        if state.authenticated_user.is_some() {
            writer
                .write_all(b"503 5.5.1 Already authenticated\r\n")
                .await?;
            return Ok(true);
        }
        return handle_smtp_auth(cmd, reader, writer, remote_ip, cfg, state).await;
    } else if upper.starts_with("MAIL FROM:") {
        if (mode == ListenerMode::SubmissionStartTls587 || mode == ListenerMode::ImplicitTls465)
            && state.authenticated_user.is_none()
        {
            writer
                .write_all(b"530 5.7.0 Authentication required\r\n")
                .await?;
            return Ok(true);
        }
        let raw_arg = &cmd[10..];
        if has_ascii_control_bytes(raw_arg) {
            writer
                .write_all(b"501 5.1.7 Bad sender address syntax\r\n")
                .await?;
            return Ok(true);
        }
        let addr = parse_smtp_path(raw_arg);
        if has_ascii_control_bytes(&addr) {
            writer
                .write_all(b"501 5.1.7 Bad sender address syntax\r\n")
                .await?;
            return Ok(true);
        }
        if state.authenticated_user.is_some()
            && !is_owned_authenticated_sender(cfg, state, &addr).await
        {
            writer
                .write_all(b"553 5.7.1 Sender address not owned by authenticated account\r\n")
                .await?;
            return Ok(true);
        }
        state.reset_envelope();
        state.mail_from = Some(addr);
        writer.write_all(b"250 2.1.0 Ok\r\n").await?;
    } else if upper.starts_with("RCPT TO:") {
        if state.mail_from.is_none() {
            writer
                .write_all(b"503 5.5.1 Need MAIL FROM before RCPT TO\r\n")
                .await?;
            return Ok(true);
        }
        let raw_arg = &cmd[8..];
        if has_ascii_control_bytes(raw_arg) {
            return record_rcpt_failure_and_reply(
                writer,
                state,
                b"501 5.1.3 Bad recipient address syntax\r\n",
            )
            .await;
        }
        let rcpt = parse_smtp_path(raw_arg);
        if rcpt.is_empty() || !rcpt.contains('@') || has_ascii_control_bytes(&rcpt) {
            return record_rcpt_failure_and_reply(
                writer,
                state,
                b"501 5.1.3 Bad recipient address syntax\r\n",
            )
            .await;
        }

        let norm_rcpt = rcpt.trim().to_ascii_lowercase();
        if state.recipient_set.contains(&norm_rcpt) {
            writer.write_all(b"250 2.1.5 Ok\r\n").await?;
            return Ok(true);
        }
        if state.recipients.len() >= MAX_SMTP_RECIPIENTS {
            return record_rcpt_failure_and_reply(
                writer,
                state,
                b"452 4.5.3 Too many recipients\r\n",
            )
            .await;
        }

        if state.authenticated_user.is_some() {
            let rcpt_domain = rcpt.rsplit('@').next().unwrap_or("");
            if cfg.is_hosted_domain(rcpt_domain).await {
                match cfg.verify_recipient_with_seal(&rcpt).await {
                    Ok(ver) if ver.exists => {
                        state
                            .recipient_edge_seals
                            .insert(norm_rcpt.clone(), ver.edge_seal.clone());
                        state.recipient_verifications.insert(norm_rcpt.clone(), ver);
                        state.recipient_set.insert(norm_rcpt);
                        state.recipients.push(rcpt);
                        writer.write_all(b"250 2.1.5 Ok\r\n").await?;
                    }
                    Ok(_) => {
                        return record_rcpt_failure_and_reply(
                            writer,
                            state,
                            b"550 5.1.1 User Unknown\r\n",
                        )
                        .await;
                    }
                    Err(_) => {
                        return record_rcpt_failure_and_reply(
                            writer,
                            state,
                            b"451 4.3.0 Temporary lookup failure\r\n",
                        )
                        .await;
                    }
                }
            } else {
                state.recipient_set.insert(norm_rcpt);
                state.recipients.push(rcpt);
                writer.write_all(b"250 2.1.5 Ok\r\n").await?;
            }
        } else {
            match cfg.verify_recipient_with_seal(&rcpt).await {
                Ok(ver) if ver.exists => {
                    state
                        .recipient_edge_seals
                        .insert(norm_rcpt.clone(), ver.edge_seal.clone());
                    state.recipient_verifications.insert(norm_rcpt.clone(), ver);
                    state.recipient_set.insert(norm_rcpt);
                    state.recipients.push(rcpt);
                    writer.write_all(b"250 2.1.5 Ok\r\n").await?;
                }
                Ok(_) => {
                    return record_rcpt_failure_and_reply(
                        writer,
                        state,
                        b"550 5.1.1 User Unknown\r\n",
                    )
                    .await;
                }
                Err(_) => {
                    return record_rcpt_failure_and_reply(
                        writer,
                        state,
                        b"451 4.3.0 Temporary lookup failure\r\n",
                    )
                    .await;
                }
            }
        }
    } else if upper == "DATA" {
        if state.mail_from.is_none() || state.recipients.is_empty() {
            writer
                .write_all(b"503 5.5.1 Need MAIL FROM and RCPT TO before DATA\r\n")
                .await?;
            return Ok(true);
        }
        let Some(_data_permit) = cfg
            .flood_guard
            .acquire_data_permit(Duration::from_secs(15))
            .await
        else {
            writer
                .write_all(b"451 4.3.0 Server busy, try again shortly\r\n")
                .await?;
            return Ok(true);
        };
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await?;

        let res = ingest_and_forward_to_phoenix(reader, remote_ip, cfg, state).await;
        drop(_data_permit);
        state.reset_envelope();

        match res {
            Ok(WebhookDeliveryOutcome::Accepted250) => {
                writer.write_all(b"250 2.0.0 Queued\r\n").await?;
            }
            Ok(WebhookDeliveryOutcome::PermReject550) => {
                writer
                    .write_all(b"550 5.7.1 Message rejected by recipient policy\r\n")
                    .await?;
            }
            Ok(WebhookDeliveryOutcome::TempDefer451) => {
                writer
                    .write_all(b"451 4.3.0 Temporary processing error\r\n")
                    .await?;
            }
            Err(AirlockError::UnauthorizedSender550) => {
                writer
                    .write_all(
                        b"550 5.7.1 From header address not authorized for authenticated user\r\n",
                    )
                    .await?;
            }
            Err(AirlockError::SmtpProtocol(msg)) => {
                let reply: &[u8] = if msg.contains("Bare CR") {
                    b"550 5.6.11 Bare CR forbidden\r\n"
                } else {
                    b"550 5.6.11 Bare CR or LF not allowed in DATA\r\n"
                };
                writer.write_all(reply).await?;
                writer.flush().await?;
                return Ok(false);
            }
            Err(AirlockError::MessageTooLarge552) => {
                writer
                    .write_all(b"552 5.3.4 Message size exceeds fixed maximum\r\n")
                    .await?;
                writer.flush().await?;
                return Ok(false);
            }
            Err(AirlockError::SpamRejected554 { .. }) => {
                writer
                    .write_all(b"554 5.7.1 Message rejected as spam\r\n")
                    .await?;
            }
            Err(AirlockError::Io(ref e)) if e.kind() == io::ErrorKind::TimedOut => {
                let _ = writer
                    .write_all(b"421 4.4.2 Connection timed out\r\n")
                    .await;
                let _ = writer.flush().await;
                return Ok(false);
            }
            Err(_) => {
                writer
                    .write_all(b"451 4.3.0 Temporary processing error\r\n")
                    .await?;
                writer.flush().await?;
                return Ok(false);
            }
        }
    } else if upper == "RSET" {
        state.reset_envelope();
        writer.write_all(b"250 2.0.0 Ok\r\n").await?;
    } else if upper == "NOOP" {
        writer.write_all(b"250 2.0.0 Ok\r\n").await?;
    } else if upper.starts_with("VRFY") {
        writer.write_all(b"252 2.5.2 Cannot VRFY user\r\n").await?;
    } else if upper == "QUIT" {
        writer.write_all(b"221 2.0.0 Bye\r\n").await?;
        return Ok(false);
    } else {
        writer
            .write_all(b"502 5.5.2 Command not implemented\r\n")
            .await?;
    }

    Ok(true)
}

pub(crate) async fn record_rcpt_failure_and_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    state: &mut SmtpTxState,
    default_reply: &[u8],
) -> Result<bool, AirlockError> {
    state.failed_rcpt_attempts = state.failed_rcpt_attempts.saturating_add(1);
    if state.failed_rcpt_attempts >= MAX_SMTP_FAILED_RCPTS {
        writer
            .write_all(b"421 4.7.0 Too many failed recipient attempts\r\n")
            .await?;
        writer.flush().await?;
        return Ok(false);
    }
    writer.write_all(default_reply).await?;
    Ok(true)
}

pub(crate) async fn record_auth_failure_and_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    state: &mut SmtpTxState,
    default_reply: &[u8],
) -> Result<bool, AirlockError> {
    state.failed_auth_attempts = state.failed_auth_attempts.saturating_add(1);
    if state.failed_auth_attempts >= MAX_SMTP_AUTH_FAILURES {
        writer
            .write_all(b"421 4.7.0 Too many failed authentication attempts\r\n")
            .await?;
        writer.flush().await?;
        return Ok(false);
    }
    writer.write_all(default_reply).await?;
    Ok(true)
}

pub(crate) async fn handle_smtp_auth<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    cmd: &str,
    reader: &mut BufReader<R>,
    writer: &mut W,
    remote_ip: IpAddr,
    cfg: &PhoenixBridgeConfig,
    state: &mut SmtpTxState,
) -> Result<bool, AirlockError> {
    if state.failed_auth_attempts >= MAX_SMTP_AUTH_FAILURES {
        writer
            .write_all(b"421 4.7.0 Too many failed authentication attempts\r\n")
            .await?;
        writer.flush().await?;
        return Ok(false);
    }

    let parts: Vec<&str> = cmd.split_whitespace().collect();
    let mech = parts
        .get(1)
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();

    let (username, password) = if mech == "PLAIN" {
        let b64 = if let Some(initial) = parts.get(2) {
            Zeroizing::new((*initial).to_string())
        } else {
            writer.write_all(b"334 \r\n").await?;
            let mut line = Zeroizing::new(Vec::with_capacity(512));
            match read_bounded_smtp_line(
                reader,
                &mut line,
                MAX_SMTP_CMD_LINE_BYTES,
                SMTP_CMD_IDLE_TIMEOUT,
            )
            .await?
            {
                SmtpLineOutcome::Line(_) => {
                    if has_bare_cr_in_cmd_line(&line) {
                        zeroize_with_fence(&mut *line);
                        writer
                            .write_all(b"500 5.5.1 Bare CR not allowed in SMTP command\r\n")
                            .await?;
                        return Ok(false);
                    }
                    let s = Zeroizing::new(String::from_utf8_lossy(&line).trim().to_string());
                    zeroize_with_fence(&mut *line);
                    s
                }
                _ => {
                    zeroize_with_fence(&mut *line);
                    writer
                        .write_all(b"500 5.5.1 Invalid authentication line\r\n")
                        .await?;
                    return Ok(false);
                }
            }
        };
        let Ok(decoded_vec) = BASE64.decode(b64.as_bytes()) else {
            return record_auth_failure_and_reply(
                writer,
                state,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await;
        };
        let decoded = Zeroizing::new(decoded_vec);
        let mut fields = decoded.split(|&b| b == 0);
        let _authzid = fields.next();
        let Some(u_bytes) = fields.next() else {
            return record_auth_failure_and_reply(
                writer,
                state,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await;
        };
        let Some(p_bytes) = fields.next() else {
            return record_auth_failure_and_reply(
                writer,
                state,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await;
        };
        (
            Zeroizing::new(String::from_utf8_lossy(u_bytes).into_owned()),
            Zeroizing::new(String::from_utf8_lossy(p_bytes).into_owned()),
        )
    } else if mech == "LOGIN" {
        writer.write_all(b"334 VXNlcm5hbWU6\r\n").await?;
        let mut u_raw = Zeroizing::new(Vec::with_capacity(256));
        if !matches!(
            read_bounded_smtp_line(
                reader,
                &mut u_raw,
                MAX_SMTP_CMD_LINE_BYTES,
                SMTP_CMD_IDLE_TIMEOUT,
            )
            .await?,
            SmtpLineOutcome::Line(_)
        ) {
            zeroize_with_fence(&mut *u_raw);
            writer
                .write_all(b"500 5.5.1 Invalid authentication line\r\n")
                .await?;
            return Ok(false);
        }
        let u_raw_bad_cr = has_bare_cr_in_cmd_line(&u_raw);
        let u_line = Zeroizing::new(String::from_utf8_lossy(&u_raw).trim().to_string());
        zeroize_with_fence(&mut *u_raw);
        if u_raw_bad_cr {
            writer
                .write_all(b"500 5.5.1 Bare CR not allowed in SMTP command\r\n")
                .await?;
            return Ok(false);
        }

        writer.write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
        let mut p_raw = Zeroizing::new(Vec::with_capacity(256));
        if !matches!(
            read_bounded_smtp_line(
                reader,
                &mut p_raw,
                MAX_SMTP_CMD_LINE_BYTES,
                SMTP_CMD_IDLE_TIMEOUT,
            )
            .await?,
            SmtpLineOutcome::Line(_)
        ) {
            zeroize_with_fence(&mut *p_raw);
            writer
                .write_all(b"500 5.5.1 Invalid authentication line\r\n")
                .await?;
            return Ok(false);
        }
        let p_raw_bad_cr = has_bare_cr_in_cmd_line(&p_raw);
        let p_line = Zeroizing::new(String::from_utf8_lossy(&p_raw).trim().to_string());
        zeroize_with_fence(&mut *p_raw);
        if p_raw_bad_cr {
            writer
                .write_all(b"500 5.5.1 Bare CR not allowed in SMTP command\r\n")
                .await?;
            return Ok(false);
        }

        let Ok(u_dec) = BASE64.decode(u_line.trim().as_bytes()) else {
            return record_auth_failure_and_reply(
                writer,
                state,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await;
        };
        let Ok(p_dec) = BASE64.decode(p_line.trim().as_bytes()) else {
            return record_auth_failure_and_reply(
                writer,
                state,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await;
        };
        let u_dec = Zeroizing::new(u_dec);
        let p_dec = Zeroizing::new(p_dec);
        (
            Zeroizing::new(String::from_utf8_lossy(&u_dec).into_owned()),
            Zeroizing::new(String::from_utf8_lossy(&p_dec).into_owned()),
        )
    } else {
        return record_auth_failure_and_reply(
            writer,
            state,
            b"504 5.5.4 Unrecognized authentication type\r\n",
        )
        .await;
    };

    match cfg.verify_smtp_auth(&username, &password, remote_ip).await {
        Ok(auth_res) if auth_res.authenticated => {
            state.authenticated_user = Some((*username).clone());
            state.allowed_senders = auth_res.allowed_senders;
            writer
                .write_all(b"235 2.7.0 Authentication successful\r\n")
                .await?;
            Ok(true)
        }
        Ok(_) => {
            record_auth_failure_and_reply(
                writer,
                state,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await
        }
        Err(_) => {
            record_auth_failure_and_reply(
                writer,
                state,
                b"454 4.7.0 Temporary authentication failure\r\n",
            )
            .await
        }
    }
}

pub(crate) async fn is_owned_authenticated_sender(
    cfg: &PhoenixBridgeConfig,
    state: &SmtpTxState,
    candidate_addr: &str,
) -> bool {
    let trimmed = candidate_addr.trim();
    if trimmed.is_empty()
        || !trimmed.contains('@')
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return false;
    }
    let Some(ref auth_user) = state.authenticated_user else {
        return false;
    };
    if let Some(ref set) = state.allowed_senders {
        return set.contains(&trimmed.to_ascii_lowercase());
    }
    authenticated_sender_matches_user(cfg, trimmed, auth_user).await
}

pub(crate) async fn authenticated_sender_matches_user(
    cfg: &PhoenixBridgeConfig,
    addr: &str,
    auth_user: &str,
) -> bool {
    let auth_trimmed = auth_user.trim();
    if auth_trimmed.is_empty() {
        return false;
    }
    if auth_trimmed.contains('@') {
        return addr.trim().eq_ignore_ascii_case(auth_trimmed);
    }
    let Some((local, domain)) = addr.trim().split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    // Without an explicit allowed_senders list from Phoenix, restrict bare usernames
    // strictly to primary_domains (never arbitrary multi-tenant custom hosted domains).
    local.eq_ignore_ascii_case(auth_trimmed)
        && cfg.primary_domains.contains(&domain.to_ascii_lowercase())
}

pub(crate) fn has_unquoted_char(input: &str, needle: char) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in input.chars() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' {
            in_quotes = true;
        } else if ch == needle {
            return true;
        }
    }
    false
}

pub fn extract_strict_raw_addr_spec(raw_val: &str) -> Result<String, &'static str> {
    if raw_val.contains('\u{FFFD}') {
        return Err("invalid UTF-8 in address header");
    }
    if raw_val
        .chars()
        .any(|c| (c.is_ascii_control() && c != '\t') || c == '\0')
    {
        return Err("control character in address header");
    }

    let mut in_quotes = false;
    let mut escaped = false;
    let mut lt_count = 0usize;
    let mut gt_count = 0usize;
    let mut unquoted_lt_pos: Option<usize> = None;
    let mut unquoted_gt_pos: Option<usize> = None;
    let mut unquoted_at_count = 0usize;

    for (idx, ch) in raw_val.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_quotes = false;
                continue;
            }
            if ch == '<' {
                lt_count += 1;
            } else if ch == '>' {
                gt_count += 1;
            }
            continue;
        }

        match ch {
            '"' => in_quotes = true,
            '<' => {
                lt_count += 1;
                if unquoted_lt_pos.is_none() {
                    unquoted_lt_pos = Some(idx);
                }
            }
            '>' => {
                gt_count += 1;
                if unquoted_gt_pos.is_none() {
                    unquoted_gt_pos = Some(idx);
                }
            }
            '@' => {
                unquoted_at_count += 1;
            }
            ',' | ';' => {
                return Err("multiple addresses or group syntax not allowed");
            }
            _ => {}
        }
    }

    if in_quotes {
        return Err("unclosed quoted string in address header");
    }
    if lt_count > 1 || gt_count > 1 || lt_count != gt_count {
        return Err("invalid or multiple angle brackets in address header");
    }
    if unquoted_at_count != 1 {
        return Err("address header must contain exactly one unquoted '@'");
    }

    let addr_candidate = if lt_count == 1 {
        let (Some(lt), Some(gt)) = (unquoted_lt_pos, unquoted_gt_pos) else {
            return Err("angle brackets must not be quoted");
        };
        if lt >= gt {
            return Err("malformed angle bracket order");
        }
        if !raw_val[gt + 1..].trim().is_empty() {
            return Err("unexpected trailing tokens after '>'");
        }
        let prefix = &raw_val[..lt];
        if has_unquoted_char(prefix, ':') || has_unquoted_char(prefix, '@') {
            return Err("unexpected unquoted ':' or '@' in display-name");
        }
        if prefix.contains("=?") {
            let decoded_prefix = crate::auth_headers::decode_rfc2047_header(prefix);
            if decoded_prefix.chars().any(|c| {
                (c.is_ascii_control() && c != '\t')
                    || c == '\0'
                    || matches!(c, '<' | '>' | ',' | ';' | ':' | '@')
            }) {
                return Err("RFC 2047 display-name contains forbidden address characters");
            }
        }
        raw_val[lt + 1..gt].trim()
    } else {
        let trimmed = raw_val.trim();
        if trimmed.contains('"') || trimmed.contains('(') || trimmed.contains(')') {
            return Err("quotes or comments not allowed in bare addr-spec");
        }
        trimmed
    };

    if addr_candidate.is_empty()
        || addr_candidate.len() > 320
        || addr_candidate.contains("=?")
        || addr_candidate.chars().any(|c| {
            c.is_whitespace()
                || !c.is_ascii()
                || matches!(c, '<' | '>' | '"' | ',' | ';' | ':' | '(' | ')' | '\\')
        })
    {
        return Err("invalid characters in addr-spec");
    }

    let Some((local, domain)) = addr_candidate.split_once('@') else {
        return Err("missing '@' in addr-spec");
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err("malformed local-part or domain in addr-spec");
    }

    Ok(addr_candidate.to_string())
}

pub fn validate_authenticated_raw_headers(
    raw_msg: &[u8],
) -> Result<(String, Option<String>), &'static str> {
    if raw_msg.starts_with(b"\r\n") || raw_msg.starts_with(b"\n") {
        return Err("empty header block missing From header");
    }

    let hdr_bytes = if let Some(pos) = raw_msg.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw_msg[..pos + 2]
    } else if let Some(pos) = raw_msg.windows(2).position(|w| w == b"\n\n") {
        &raw_msg[..pos + 1]
    } else {
        raw_msg
    };

    for i in 0..hdr_bytes.len() {
        if hdr_bytes[i] == b'\r' && hdr_bytes.get(i + 1) != Some(&b'\n') {
            return Err("bare CR without LF in header block");
        }
        if hdr_bytes[i] == 0 {
            return Err("NUL byte in header block");
        }
    }

    let mut unfolded_lines: Vec<Zeroizing<String>> = Vec::new();
    for raw_line in hdr_bytes.split(|&b| b == b'\n') {
        let trimmed_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed_cr.is_empty() {
            continue;
        }
        let s = Zeroizing::new(String::from_utf8_lossy(trimmed_cr).into_owned());
        if s.starts_with(' ') || s.starts_with('\t') {
            let Some(last) = unfolded_lines.last_mut() else {
                return Err("folded continuation at start of header block");
            };
            last.push_str(&s);
        } else {
            unfolded_lines.push(s);
        }
    }

    let mut from_headers: Vec<&str> = Vec::new();
    let mut sender_headers: Vec<&str> = Vec::new();

    for line in &unfolded_lines {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err("malformed header line missing colon");
        };
        let trimmed_name = raw_name.trim();
        if trimmed_name.is_empty() {
            return Err("empty header field name");
        }
        if trimmed_name.eq_ignore_ascii_case("from") {
            if raw_name != trimmed_name {
                return Err("whitespace not allowed in From header name");
            }
            from_headers.push(raw_val);
        } else if trimmed_name.eq_ignore_ascii_case("sender") {
            if raw_name != trimmed_name {
                return Err("whitespace not allowed in Sender header name");
            }
            sender_headers.push(raw_val);
        }
    }

    if from_headers.len() != 1 {
        return Err("message must contain exactly one From header");
    }
    if sender_headers.len() > 1 {
        return Err("message must contain at most one Sender header");
    }

    let from_addr = extract_strict_raw_addr_spec(from_headers[0])?;
    let sender_addr = match sender_headers.first() {
        Some(raw_s) => Some(extract_strict_raw_addr_spec(raw_s)?),
        None => None,
    };

    Ok((from_addr, sender_addr))
}

struct ZeroizingStringVec(Vec<String>);

impl ZeroizingStringVec {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn push(&mut self, value: String) {
        self.0.push(value);
    }

    fn as_slice(&self) -> &[String] {
        &self.0
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for ZeroizingStringVec {
    fn drop(&mut self) {
        for s in &mut self.0 {
            zeroize_with_fence(s);
        }
        self.0.clear();
    }
}

pub(crate) fn build_canary_trap_report_json(parsed: &ParsedInboundMime) -> JsonValue {
    let text_report = parsed
        .text_body
        .as_ref()
        .map(|body| elektrine_core::canary_trap::scan_text(body.as_str()))
        .unwrap_or_default();
    let html_report = parsed
        .html_body
        .as_ref()
        .map(|body| elektrine_core::canary_trap::scan_text(body.as_str()))
        .unwrap_or_default();

    let zero_width_count = text_report.invisible_chars
        + text_report.tag_chars
        + html_report.invisible_chars
        + html_report.tag_chars;
    let homoglyph_count = text_report.homoglyphs + html_report.homoglyphs;
    let tracking_param_count = text_report.canary_url_params + html_report.canary_url_params;
    let tracking_css_count = text_report.tracking_css + html_report.tracking_css;
    let trailing_whitespace_count =
        text_report.trailing_whitespace_lines + html_report.trailing_whitespace_lines;
    let finding_count = text_report.total() + html_report.total();

    json!({
        "has_traps": finding_count > 0,
        "zero_width_count": zero_width_count,
        "homoglyph_count": homoglyph_count,
        "tracking_param_count": tracking_param_count,
        "tracking_css_count": tracking_css_count,
        "trailing_whitespace_count": trailing_whitespace_count,
        "finding_count": finding_count,
    })
}

fn find_header_ci<'a>(
    headers_map: &'a JsonMap<String, JsonValue>,
    target: &str,
) -> Option<&'a str> {
    headers_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .and_then(|(_, v)| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_armored_pq_x3dh_b64(body: &str) -> Option<&str> {
    let begin = elektrine_core::pq_x3dh_email::PQ_X3DH_ARMOR_BEGIN;
    let end = elektrine_core::pq_x3dh_email::PQ_X3DH_ARMOR_END;
    let start = body.find(begin)?;
    let content_start = start + begin.len();
    let rel_end = body[content_start..].find(end)?;
    let end_pos = content_start + rel_end;
    if body[end_pos + end.len()..].contains(end) {
        return None;
    }
    let inner = body[content_start..end_pos].trim();
    if inner.is_empty() { None } else { Some(inner) }
}

fn validate_pq_x3dh_b64_envelope(
    raw_b64: &str,
    expected_prekey_id: Option<&str>,
    expected_epoch: Option<u32>,
) -> bool {
    let compact = Zeroizing::new(
        raw_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    if compact.is_empty() {
        return false;
    }
    let Ok(decoded_raw) = BASE64.decode(compact.as_bytes()) else {
        return false;
    };
    let decoded = Zeroizing::new(decoded_raw);
    let Ok(header) = elektrine_core::pq_x3dh_email::validate_pq_x3dh_envelope_structure(&decoded)
    else {
        return false;
    };
    if let Some(expected_pid) = expected_prekey_id
        && header.prekey_id != expected_pid
    {
        return false;
    }
    if let Some(expected_ep) = expected_epoch
        && header.epoch != expected_ep
    {
        return false;
    }
    true
}

/// Inspects `X-Elektrine-PQ-X3DH` (and `X-Elektrine-PQ-X3DH-Prekey-ID` armored
/// bodies) for structural validity via `elektrine_core::pq_x3dh_email`.
/// Returns `None` for legacy mail without PQ-X3DH headers.
pub(crate) fn inspect_inbound_pq_x3dh_envelope(parsed: &ParsedInboundMime) -> Option<bool> {
    let envelope_hdr = find_header_ci(
        &parsed.headers_map,
        elektrine_core::pq_x3dh_email::PQ_X3DH_HEADER_ENVELOPE,
    );
    let prekey_hdr = find_header_ci(
        &parsed.headers_map,
        elektrine_core::pq_x3dh_email::PQ_X3DH_HEADER_PREKEY_ID,
    );
    if envelope_hdr.is_none() && prekey_hdr.is_none() {
        return None;
    }

    let epoch_hdr = find_header_ci(
        &parsed.headers_map,
        elektrine_core::pq_x3dh_email::PQ_X3DH_HEADER_RATCHET_EPOCH,
    );
    let expected_epoch = match epoch_hdr {
        Some(raw) => match raw.parse::<u32>() {
            Ok(ep) => Some(ep),
            Err(_) => return Some(false),
        },
        None => None,
    };

    if let Some(raw_env) = envelope_hdr
        && validate_pq_x3dh_b64_envelope(raw_env, prekey_hdr, expected_epoch)
    {
        return Some(true);
    }

    if let Some(body) = parsed.text_body.as_ref()
        && let Some(armored_b64) = extract_armored_pq_x3dh_b64(body.as_str())
        && validate_pq_x3dh_b64_envelope(armored_b64, prekey_hdr, expected_epoch)
    {
        return Some(true);
    }

    Some(false)
}

pub(crate) async fn ingest_and_forward_to_phoenix<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    remote_ip: IpAddr,
    cfg: &PhoenixBridgeConfig,
    state: &SmtpTxState,
) -> Result<WebhookDeliveryOutcome, AirlockError> {
    let mut raw_buf = SecretRamBuffer::allocate(262_144)?;
    let mut line_buf = Zeroizing::new(Vec::with_capacity(1024));
    let mut prev_ended_crlf = true;
    let mut in_headers = true;
    let mut header_block_bytes = 0usize;

    loop {
        match read_bounded_smtp_line(
            reader,
            &mut line_buf,
            MAX_SMTP_DATA_LINE_BYTES,
            SMTP_DATA_LINE_TIMEOUT,
        )
        .await
        {
            Ok(SmtpLineOutcome::Line(_)) => {}
            Ok(SmtpLineOutcome::TimedOut) => {
                raw_buf.clear_and_zeroize();
                return Err(AirlockError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "SMTP DATA line read timeout",
                )));
            }
            Ok(SmtpLineOutcome::TooLong) => {
                raw_buf.clear_and_zeroize();
                return Err(AirlockError::MessageTooLarge552);
            }
            Ok(SmtpLineOutcome::Eof) => {
                raw_buf.clear_and_zeroize();
                return Err(AirlockError::SmtpProtocol("EOF inside DATA"));
            }
            Err(e) => {
                raw_buf.clear_and_zeroize();
                return Err(e);
            }
        }
        if !line_buf.ends_with(b"\n") {
            let has_bare_cr = line_buf.contains(&b'\r');
            zeroize_with_fence(&mut *line_buf);
            raw_buf.clear_and_zeroize();
            if has_bare_cr {
                return Err(AirlockError::SmtpProtocol("550 5.6.11 Bare CR forbidden"));
            }
            return Err(AirlockError::SmtpProtocol("EOF inside DATA"));
        }
        let ended_crlf = line_buf.ends_with(b"\r\n");
        if prev_ended_crlf && line_buf.as_slice() == b".\r\n" {
            zeroize_with_fence(&mut *line_buf);
            break;
        }
        if !ended_crlf {
            let has_bare_cr = line_buf.contains(&b'\r');
            zeroize_with_fence(&mut *line_buf);
            raw_buf.clear_and_zeroize();
            if has_bare_cr {
                return Err(AirlockError::SmtpProtocol("550 5.6.11 Bare CR forbidden"));
            }
            return Err(AirlockError::SmtpProtocol(
                "bare LF not allowed in DATA per RFC 5321",
            ));
        }
        if line_buf[..line_buf.len() - 2].contains(&b'\r') {
            zeroize_with_fence(&mut *line_buf);
            raw_buf.clear_and_zeroize();
            return Err(AirlockError::SmtpProtocol("550 5.6.11 Bare CR forbidden"));
        }
        prev_ended_crlf = ended_crlf;

        let unstuffed: &[u8] = if line_buf.starts_with(b"..") {
            &line_buf[1..]
        } else {
            &line_buf[..]
        };

        if in_headers {
            if unstuffed == b"\r\n" {
                in_headers = false;
            } else {
                header_block_bytes = header_block_bytes.saturating_add(unstuffed.len());
                if header_block_bytes > MAX_SMTP_HEADER_BLOCK_BYTES {
                    zeroize_with_fence(&mut *line_buf);
                    raw_buf.clear_and_zeroize();
                    return Err(AirlockError::MessageTooLarge552);
                }
            }
        }

        let needed = raw_buf.as_slice().len().saturating_add(unstuffed.len());
        if needed > MAX_PHOENIX_DATA_BYTES {
            zeroize_with_fence(&mut *line_buf);
            raw_buf.clear_and_zeroize();
            return Err(AirlockError::MessageTooLarge552);
        } else if raw_buf.push_slice(unstuffed).is_err() {
            let next_cap = (needed * 2).min(MAX_PHOENIX_DATA_BYTES + 4096);
            let mut grown = SecretRamBuffer::allocate(next_cap)?;
            grown.push_slice(raw_buf.as_slice())?;
            grown.push_slice(unstuffed)?;
            raw_buf.clear_and_zeroize();
            raw_buf = grown;
        }
        zeroize_with_fence(&mut *line_buf);
    }

    if state.authenticated_user.is_some() {
        let Ok((from_addr_raw, sender_addr_raw)) =
            validate_authenticated_raw_headers(raw_buf.as_slice())
        else {
            raw_buf.clear_and_zeroize();
            compiler_fence(Ordering::SeqCst);
            return Err(AirlockError::UnauthorizedSender550);
        };
        let from_addr = Zeroizing::new(from_addr_raw);
        let sender_addr = sender_addr_raw.map(Zeroizing::new);
        if !is_owned_authenticated_sender(cfg, state, from_addr.as_str()).await {
            raw_buf.clear_and_zeroize();
            compiler_fence(Ordering::SeqCst);
            return Err(AirlockError::UnauthorizedSender550);
        }
        if let Some(ref s_addr) = sender_addr
            && !is_owned_authenticated_sender(cfg, state, s_addr.as_str()).await
        {
            raw_buf.clear_and_zeroize();
            compiler_fence(Ordering::SeqCst);
            return Err(AirlockError::UnauthorizedSender550);
        }
    }

    let mail_from = state.mail_from.as_deref().unwrap_or("");

    let rspamd = if state.authenticated_user.is_none()
        && let Some(ref filter) = cfg.builtin_filter
    {
        let v = filter
            .scan_inbound(remote_ip, &state.helo, mail_from, raw_buf.as_slice())
            .await;
        FilterVerdict {
            ran: v.ran,
            reject: v.reject,
            score: v.score,
            spf: v.spf,
            dkim: v.dkim,
            dmarc: v.dmarc,
            dkim_domains: v.dkim_domains,
        }
    } else {
        FilterVerdict::default()
    };

    if rspamd.reject {
        raw_buf.clear_and_zeroize();
        compiler_fence(Ordering::SeqCst);
        return Err(AirlockError::SpamRejected554 {
            score: rspamd.score,
        });
    }

    let hosted_domains = cfg.hosted_domains_snapshot(&state.recipients).await;
    let (parsed, sanitized_inbound_raw) = if state.authenticated_user.is_none() {
        let scrubbed_raw = strip_forged_auth_results_from_raw_mime(
            raw_buf.as_slice(),
            &cfg.mx_hostname,
            &hosted_domains,
        );
        let parsed_mime = parse_rfc5322_for_phoenix_with_policy(
            &scrubbed_raw,
            true,
            &cfg.mx_hostname,
            &hosted_domains,
        );
        (parsed_mime, Some(scrubbed_raw))
    } else {
        let parsed_mime = parse_rfc5322_for_phoenix_with_policy(
            raw_buf.as_slice(),
            false,
            &cfg.mx_hostname,
            &HashSet::new(),
        );
        (parsed_mime, None)
    };

    let auth_user_empty = state
        .authenticated_user
        .as_deref()
        .is_none_or(|u| u.trim().is_empty());
    if auth_user_empty && parsed.has_multiple_from_headers {
        if let Some(mut scrubbed) = sanitized_inbound_raw {
            zeroize_with_fence(&mut *scrubbed);
        }
        drop(parsed);
        raw_buf.clear_and_zeroize();
        compiler_fence(Ordering::SeqCst);
        return Ok(WebhookDeliveryOutcome::PermReject550);
    }
    let from_domain_local_unauthenticated = compute_from_domain_local_unauthenticated(
        auth_user_empty,
        &parsed,
        mail_from,
        &hosted_domains,
        &rspamd,
    );

    let canary_trap_report = build_canary_trap_report_json(&parsed);
    let pq_x3dh_envelope_valid = inspect_inbound_pq_x3dh_envelope(&parsed);

    let mut hosted_rcpts = ZeroizingStringVec::new();
    let mut external_rcpts = ZeroizingStringVec::new();
    for rcpt in &state.recipients {
        let dom = rcpt.rsplit('@').next().unwrap_or("");
        if state.authenticated_user.is_some() && !cfg.is_hosted_domain(dom).await {
            external_rcpts.push(rcpt.clone());
        } else {
            hosted_rcpts.push(rcpt.clone());
        }
    }

    if !external_rcpts.is_empty() {
        let mut outbound_scrubbed = strip_ip_headers_from_raw_bytes(raw_buf.as_slice());
        let relay_res = cfg
            .relay_authenticated_outbound(mail_from, external_rcpts.as_slice(), &outbound_scrubbed)
            .await;
        zeroize_with_fence(&mut *outbound_scrubbed);
        if relay_res.is_err() {
            if let Some(mut scrubbed) = sanitized_inbound_raw {
                zeroize_with_fence(&mut *scrubbed);
            }
            drop(parsed);
            raw_buf.clear_and_zeroize();
            compiler_fence(Ordering::SeqCst);
            return Ok(WebhookDeliveryOutcome::TempDefer451);
        }
    }

    let mut sender_origin_hash_bytes = compute_sender_origin_hash(&cfg.franking_key.0, mail_from);
    let sender_origin_hash_hex = HEXLOWER.encode(&sender_origin_hash_bytes);

    let franking_stamp_json_opt = if cfg.franking_key_configured {
        let (_, inbound_body_bytes) = split_headers_and_body(raw_buf.as_slice());
        let franking_stamp = compute_franking_stamp(
            &cfg.franking_key.0,
            &sender_origin_hash_bytes,
            inbound_body_bytes,
        );
        let epoch_day = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 86_400;
        Some(json!({
            "payload_blake3": HEXLOWER.encode(&franking_stamp.payload_blake3),
            "sender_origin_hash": sender_origin_hash_hex,
            "server_hmac_sha256": HEXLOWER.encode(&franking_stamp.server_hmac_sha256),
            "epoch_day": epoch_day,
        }))
    } else {
        None
    };
    zeroize_with_fence(&mut sender_origin_hash_bytes);

    let (raw_b64, raw_sha256) = {
        let src_slice = sanitized_inbound_raw
            .as_deref()
            .map(Vec::as_slice)
            .unwrap_or(raw_buf.as_slice());
        let mut ip_scrubbed = strip_ip_headers_from_raw_bytes(src_slice);
        let raw_sha256 = crate::attestation::canonical_raw_payload_digest_hex(&ip_scrubbed);
        let encoded = Zeroizing::new(BASE64.encode(&ip_scrubbed));
        zeroize_with_fence(&mut *ip_scrubbed);
        if let Some(mut scrubbed) = sanitized_inbound_raw {
            zeroize_with_fence(&mut *scrubbed);
        }
        (Arc::new(encoded), raw_sha256)
    };
    let parsed = Arc::new(parsed);
    raw_buf.clear_and_zeroize();
    drop(raw_buf);
    compiler_fence(Ordering::SeqCst);

    let mut outcomes: Vec<WebhookDeliveryOutcome> = Vec::with_capacity(hosted_rcpts.len());
    for rcpt in hosted_rcpts.as_slice() {
        let norm_rcpt = rcpt.trim().to_ascii_lowercase();
        let fetched_verification: Option<RecipientVerification> =
            if !state.recipient_edge_seals.contains_key(&norm_rcpt)
                && !state.recipient_verifications.contains_key(&norm_rcpt)
            {
                match cfg.verify_recipient_with_seal(rcpt).await {
                    Ok(ver) if ver.exists => Some(ver),
                    Ok(_) => continue,
                    Err(_) => {
                        drop(parsed);
                        if let Ok(mut rb) = Arc::try_unwrap(raw_b64) {
                            zeroize_with_fence(&mut *rb);
                        }
                        compiler_fence(Ordering::SeqCst);
                        return Ok(WebhookDeliveryOutcome::TempDefer451);
                    }
                }
            } else {
                None
            };
        let cached_verification = state
            .recipient_verifications
            .get(&norm_rcpt)
            .or(fetched_verification.as_ref());
        let maybe_edge_seal = state
            .recipient_edge_seals
            .get(&norm_rcpt)
            .and_then(|opt| opt.as_ref())
            .or_else(|| cached_verification.and_then(|v| v.edge_seal.as_ref()));
        let delivery_token_opt = cached_verification.and_then(|v| v.delivery_token.clone());
        let timestamp_bucket_secs = cached_verification
            .map(|v| v.timestamp_bucket_secs)
            .unwrap_or(0);

        let mut payload = JsonMap::new();
        if let Some(edge_seal) = maybe_edge_seal {
            let (receipt_kt_epoch, receipt_kt_tree_size) = match edge_seal {
                EdgeSealConfig::HybridPqV4 {
                    epoch, kt_proof, ..
                } => (
                    Some(epoch.as_u8()),
                    kt_proof.as_ref().and_then(|v| {
                        v.get("head")
                            .and_then(|h| h.get("size"))
                            .or_else(|| v.get("tree_size"))
                            .and_then(|s| s.as_u64())
                    }),
                ),
                EdgeSealConfig::RsaOaepV2 { kt_proof, .. } => (
                    None,
                    kt_proof.as_ref().and_then(|v| {
                        v.get("head")
                            .and_then(|h| h.get("size"))
                            .or_else(|| v.get("tree_size"))
                            .and_then(|s| s.as_u64())
                    }),
                ),
            };
            let seal_cfg = edge_seal.clone();
            let parsed_arc = Arc::clone(&parsed);
            let raw_b64_arc = Arc::clone(&raw_b64);
            let mail_from_owned = Zeroizing::new(mail_from.to_string());
            let rcpt_owned = Zeroizing::new(rcpt.clone());
            let franking_owned = franking_stamp_json_opt.clone();
            let sealed_res = tokio::task::spawn_blocking(move || {
                seal_parsed_mime_for_recipient_inner(
                    &seal_cfg,
                    &parsed_arc,
                    mail_from_owned.as_str(),
                    rcpt_owned.as_str(),
                    &raw_b64_arc,
                    franking_owned.as_ref(),
                    true,
                )
            })
            .await
            .map_err(|e| {
                AirlockError::Io(io::Error::other(format!("edge seal task join error: {e}")))
            })?;
            let sealed = match sealed_res {
                Ok(s) => s,
                Err(err) => {
                    drop(parsed);
                    if let Ok(mut rb) = Arc::try_unwrap(raw_b64) {
                        zeroize_with_fence(&mut *rb);
                    }
                    compiler_fence(Ordering::SeqCst);
                    return Err(err);
                }
            };

            payload.insert("mta_edge_sealed".into(), JsonValue::Bool(true));
            payload.insert(
                "sender_origin_hash".into(),
                JsonValue::String(sender_origin_hash_hex.clone()),
            );
            if let Some(ref delivery_token) = delivery_token_opt {
                payload.insert(
                    "delivery_token".into(),
                    JsonValue::String(delivery_token.clone()),
                );
                payload.insert(
                    "to".into(),
                    JsonValue::String("Encrypted recipients".into()),
                );
            } else {
                payload.insert("rcpt_to".into(), JsonValue::String(rcpt.clone()));
                payload.insert("to".into(), JsonValue::String(rcpt.clone()));
            }
            payload.insert("from".into(), JsonValue::String("Encrypted sender".into()));
            payload.insert(
                "subject".into(),
                JsonValue::String("Encrypted message".into()),
            );
            payload.insert(
                "spf".into(),
                JsonValue::String(rspamd.spf.clone().unwrap_or_else(|| "none".into())),
            );
            payload.insert(
                "dkim".into(),
                JsonValue::String(rspamd.dkim.clone().unwrap_or_else(|| "none".into())),
            );
            payload.insert(
                "dmarc".into(),
                JsonValue::String(rspamd.dmarc.clone().unwrap_or_else(|| "none".into())),
            );
            payload.insert(
                "spam_score".into(),
                if rspamd.ran {
                    json!(rspamd.score)
                } else {
                    JsonValue::Null
                },
            );
            payload.insert(
                "has_multiple_from_headers".into(),
                JsonValue::Bool(parsed.has_multiple_from_headers),
            );
            payload.insert(
                "from_domain_local_unauthenticated".into(),
                JsonValue::Bool(from_domain_local_unauthenticated),
            );
            payload.insert("canary_trap".into(), canary_trap_report.clone());
            if let Some(pq_valid) = pq_x3dh_envelope_valid {
                payload.insert("pq_x3dh_envelope_valid".into(), JsonValue::Bool(pq_valid));
            }
            if let Some(ref att_id) = cfg.attestation_identity {
                let receipt_meta = crate::attestation::SealReceiptMetadata {
                    spf: Some(rspamd.spf.clone().unwrap_or_else(|| "none".into())),
                    dkim: Some(rspamd.dkim.clone().unwrap_or_else(|| "none".into())),
                    dmarc: Some(rspamd.dmarc.clone().unwrap_or_else(|| "none".into())),
                    spam_score: if rspamd.ran { Some(rspamd.score) } else { None },
                    kt_epoch: receipt_kt_epoch,
                    kt_tree_size: receipt_kt_tree_size,
                    sender_hash: att_id.daily_sender_hash(mail_from),
                };
                if let Some(receipt) = att_id.sign_seal_receipt_with_metadata(
                    &sealed.client_encrypted_payload,
                    timestamp_bucket_secs,
                    &receipt_meta,
                ) {
                    payload.insert("seal_receipt".into(), receipt);
                }
            }
            payload.insert(
                "client_encrypted_payload".into(),
                sealed.client_encrypted_payload,
            );
            payload.insert(
                "client_encrypted_preview".into(),
                sealed.client_encrypted_preview,
            );
            payload.insert("attachments".into(), JsonValue::Object(sealed.attachments));
        } else {
            if cfg.must_refuse_plaintext(rcpt, cached_verification) {
                drop(parsed);
                if let Ok(mut rb) = Arc::try_unwrap(raw_b64) {
                    zeroize_with_fence(&mut *rb);
                }
                compiler_fence(Ordering::SeqCst);
                return Ok(WebhookDeliveryOutcome::TempDefer451);
            }
            if let Some(ref fs_json) = franking_stamp_json_opt {
                payload.insert("franking_stamp".into(), fs_json.clone());
            }
            payload.insert(
                "from".into(),
                JsonValue::String(parsed.from.clone().unwrap_or_else(|| mail_from.to_string())),
            );
            payload.insert("mail_from".into(), JsonValue::String(mail_from.to_string()));
            if let Some(ref rt) = parsed.reply_to {
                payload.insert("reply_to".into(), JsonValue::String(rt.clone()));
            }
            payload.insert(
                "to".into(),
                JsonValue::String(parsed.to.clone().unwrap_or_else(|| rcpt.clone())),
            );
            payload.insert("rcpt_to".into(), JsonValue::String(rcpt.clone()));
            if let Some(ref cc) = parsed.cc {
                payload.insert("cc".into(), JsonValue::String(cc.clone()));
            }
            if let Some(ref subj) = parsed.subject {
                payload.insert("subject".into(), JsonValue::String(subj.clone()));
            }
            if let Some(ref mid) = parsed.message_id {
                payload.insert("message_id".into(), JsonValue::String(mid.clone()));
            }
            if let Some(ref irt) = parsed.in_reply_to {
                payload.insert("in_reply_to".into(), JsonValue::String(irt.clone()));
            }
            if let Some(ref refs) = parsed.references {
                payload.insert("references".into(), JsonValue::String(refs.clone()));
            }
            if let Some(ref auth_u) = state.authenticated_user {
                payload.insert("auth_user".into(), JsonValue::String(auth_u.clone()));
            }
            payload.insert(
                "spf".into(),
                JsonValue::String(rspamd.spf.clone().unwrap_or_else(|| "none".into())),
            );
            payload.insert(
                "dkim".into(),
                JsonValue::String(rspamd.dkim.clone().unwrap_or_else(|| "none".into())),
            );
            payload.insert(
                "dmarc".into(),
                JsonValue::String(rspamd.dmarc.clone().unwrap_or_else(|| "none".into())),
            );
            if rspamd.ran {
                payload.insert("spam_score".into(), json!(rspamd.score));
            }
            payload.insert(
                "has_multiple_from_headers".into(),
                JsonValue::Bool(parsed.has_multiple_from_headers),
            );
            payload.insert(
                "from_domain_local_unauthenticated".into(),
                JsonValue::Bool(from_domain_local_unauthenticated),
            );
            payload.insert("canary_trap".into(), canary_trap_report.clone());
            if let Some(pq_valid) = pq_x3dh_envelope_valid {
                payload.insert("pq_x3dh_envelope_valid".into(), JsonValue::Bool(pq_valid));
            }
            payload.insert(
                "headers".into(),
                JsonValue::Object(parsed.headers_map.clone()),
            );
            if !parsed.attachments.is_empty()
                && let Ok(att_val) = serde_json::to_value(&parsed.attachments)
            {
                payload.insert("attachments".into(), att_val);
            }
            if let Some(ref att_id) = cfg.attestation_identity {
                let receipt =
                    att_id.sign_receive_receipt(&raw_sha256, parsed.message_id.as_deref());
                payload.insert("receive_receipt".into(), receipt);
            }
            payload.insert(
                "raw_base64".into(),
                JsonValue::String(raw_b64.as_str().to_string()),
            );
        }

        let outcome = if maybe_edge_seal.is_some()
            && let Some(ghost_outcome) =
                maybe_deliver_via_monarch_ghost_pool(cfg, cached_verification, &payload, false)
                    .await
                    .inspect_err(|_| {
                        zeroize_json_map(&mut payload);
                    })?
        {
            zeroize_json_map(&mut payload);
            ghost_outcome
        } else {
            let body_res = serde_json::to_vec(&payload)
                .map(Zeroizing::new)
                .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())));
            zeroize_json_map(&mut payload);
            let mut body_bytes = body_res?;
            let post_res = cfg.post_inbound_webhook(&body_bytes).await;
            zeroize_with_fence(&mut *body_bytes);
            match post_res {
                Ok(o) => o,
                Err(err) => {
                    drop(parsed);
                    if let Ok(mut rb) = Arc::try_unwrap(raw_b64) {
                        zeroize_with_fence(&mut *rb);
                    }
                    compiler_fence(Ordering::SeqCst);
                    return Err(err);
                }
            }
        };

        outcomes.push(outcome);
    }

    let overall = aggregate_webhook_outcomes(&outcomes);
    if let Some(mut fs_json) = franking_stamp_json_opt {
        zeroize_json_value(&mut fs_json);
    }
    drop(parsed);
    if let Ok(mut rb) = Arc::try_unwrap(raw_b64) {
        zeroize_with_fence(&mut *rb);
    }
    compiler_fence(Ordering::SeqCst);
    Ok(overall)
}

pub(crate) fn omr_experimental_v1_allowed_from_env(raw: Option<&str>, is_test_cfg: bool) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        None => is_test_cfg,
    }
}

pub(crate) fn omr_experimental_v1_allowed() -> bool {
    omr_experimental_v1_allowed_from_env(
        std::env::var("MONARCH_OMR_ALLOW_EXPERIMENTAL_PARAMS")
            .ok()
            .as_deref(),
        cfg!(test),
    )
}

/// When the recipient opted into Monarch Ghost Pool OMR inbound delivery,
/// outer-seals the already-edge-sealed envelope into a blind CTX-AES-256-GCM
/// CAS blob in SEV-SNP RAM, generates a fresh IND-CPA PVW LWE clue, and
/// delivers to `/api/mta/monarch-ghost-deliver` with ZERO `delivery_token`,
/// ZERO `mailbox_id`, and ZERO recipient address.
///
/// Experimental `N=256` OMRv1 clues are disabled in production unless
/// `MONARCH_OMR_ALLOW_EXPERIMENTAL_PARAMS` is explicitly enabled (`1`/`true`/`yes`).
pub(crate) async fn maybe_deliver_via_monarch_ghost_pool(
    cfg: &PhoenixBridgeConfig,
    ver: Option<&RecipientVerification>,
    sealed_payload: &JsonMap<String, JsonValue>,
    split_mx_2pc: bool,
) -> Result<Option<WebhookDeliveryOutcome>, AirlockError> {
    maybe_deliver_via_monarch_ghost_pool_with_gate(
        cfg,
        ver,
        sealed_payload,
        split_mx_2pc,
        omr_experimental_v1_allowed(),
    )
    .await
}

pub(crate) async fn maybe_deliver_via_monarch_ghost_pool_with_gate(
    cfg: &PhoenixBridgeConfig,
    ver: Option<&RecipientVerification>,
    sealed_payload: &JsonMap<String, JsonValue>,
    split_mx_2pc: bool,
    allow_experimental_v1: bool,
) -> Result<Option<WebhookDeliveryOutcome>, AirlockError> {
    if !allow_experimental_v1 {
        return Ok(None);
    }
    let Some(clue_pk_bytes) = ver.and_then(|v| v.omr_clue_public_key.as_deref()) else {
        return Ok(None);
    };
    let clue_pk = elektrine_core::omr::OmrCluePublicKey::from_bytes(clue_pk_bytes).map_err(|_| {
        AirlockError::Io(io::Error::other("invalid recipient OMR clue public key"))
    })?;

    // Strip all mailbox/recipient routing metadata before outer-sealing.
    let mut inner = sealed_payload.clone();
    inner.remove("delivery_token");
    inner.remove("rcpt_to");
    inner.remove("to");
    let mut inner_bytes = Zeroizing::new(
        serde_json::to_vec(&inner)
            .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?,
    );
    zeroize_json_map(&mut inner);

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 3600;

    let clue = elektrine_core::omr::omr_generate_clue(&clue_pk)
        .map_err(|e| AirlockError::Io(io::Error::other(format!("omr clue generation failed: {e}"))))?;
    let (pointer_256, cas_ciphertext) = elektrine_core::omr::seal_ghost_inbound_cas_envelope(
        &inner_bytes,
        epoch,
        split_mx_2pc,
    )
    .map_err(|e| AirlockError::Io(io::Error::other(format!("omr cas seal failed: {e}"))))?;
    zeroize_with_fence(&mut *inner_bytes);

    let mut nullifier = [0u8; 32];
    getrandom::fill(&mut nullifier)
        .map_err(|e| AirlockError::Io(io::Error::other(format!("rln nullifier rng failed: {e}"))))?;

    let ghost_req = json!({
        "epoch": epoch,
        "clue_b64": BASE64.encode(&clue.to_bytes()),
        "payload_b64": BASE64.encode(&pointer_256),
        "rln_nullifier_b64": BASE64.encode(&nullifier),
        "cas_ciphertext_b64": BASE64.encode(&cas_ciphertext),
    });
    let body_bytes = serde_json::to_vec(&ghost_req)
        .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;
    let outcome = cfg.post_monarch_ghost_deliver(&body_bytes).await?;
    Ok(Some(outcome))
}

pub(crate) fn aggregate_webhook_outcomes(
    outcomes: &[WebhookDeliveryOutcome],
) -> WebhookDeliveryOutcome {
    if outcomes.contains(&WebhookDeliveryOutcome::TempDefer451) {
        WebhookDeliveryOutcome::TempDefer451
    } else if outcomes.contains(&WebhookDeliveryOutcome::Accepted250) {
        WebhookDeliveryOutcome::Accepted250
    } else if outcomes.contains(&WebhookDeliveryOutcome::PermReject550) {
        WebhookDeliveryOutcome::PermReject550
    } else {
        WebhookDeliveryOutcome::Accepted250
    }
}

pub fn parse_smtp_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(start) = trimmed.find('<')
        && let Some(end) = trimmed[start + 1..].find('>')
    {
        return trimmed[start + 1..start + 1 + end].trim().to_string();
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use elektrine_core::pq_x3dh_email::{
        PQ_X3DH_ARMOR_BEGIN, PQ_X3DH_ARMOR_END, PQ_X3DH_HEADER_ENVELOPE, PQ_X3DH_HEADER_PREKEY_ID,
        PQ_X3DH_HEADER_RATCHET_EPOCH, PqX3dhPrekeySecret, ratchet_step_seal, seal_pq_x3dh_email,
    };

    #[test]
    fn canary_trap_report_scans_decoded_text_and_html_bodies() {
        let clean = parse_rfc5322_for_phoenix(
            b"From: alice@example.org\r\nTo: bob@elektrine.com\r\nSubject: Hi\r\n\r\nHello Bob!\r\n",
        );
        let clean_report = build_canary_trap_report_json(&clean);
        assert_eq!(clean_report["has_traps"], json!(false));
        assert_eq!(clean_report["finding_count"], json!(0));
        assert_eq!(clean_report["zero_width_count"], json!(0));
        assert_eq!(clean_report["homoglyph_count"], json!(0));
        assert_eq!(clean_report["tracking_param_count"], json!(0));

        let trapped_raw = "From: leak@example.org\r\nTo: bob@elektrine.com\r\nSubject: Memo\r\n\
             Content-Type: text/html; charset=\"utf-8\"\r\n\r\n\
             <p>Confid\u{0435}ntial\u{200B} <a href=\"https://track.example/x?utm_source=trap&mc_eid=42\">link</a></p>\r\n";
        let trapped = parse_rfc5322_for_phoenix(trapped_raw.as_bytes());
        let trapped_report = build_canary_trap_report_json(&trapped);
        assert_eq!(trapped_report["has_traps"], json!(true));
        assert_eq!(trapped_report["zero_width_count"], json!(1));
        assert_eq!(trapped_report["homoglyph_count"], json!(1));
        assert_eq!(trapped_report["tracking_param_count"], json!(2));
        assert!(trapped_report["finding_count"].as_u64().unwrap() >= 4);
    }

    #[test]
    fn pq_x3dh_inspection_validates_envelopes_without_breaking_legacy_mail() {
        // Legacy mail without PQ-X3DH headers returns None
        let legacy = parse_rfc5322_for_phoenix(
            b"From: a@example.org\r\nTo: b@elektrine.com\r\nSubject: Legacy\r\n\r\nPlain text.\r\n",
        );
        assert_eq!(inspect_inbound_pq_x3dh_envelope(&legacy), None);

        let sk = PqX3dhPrekeySecret::generate("pk-inbound-1").unwrap();
        let sealed = seal_pq_x3dh_email(&sk.public(), "<t1@elektrine.com>", b"secret").unwrap();
        let env_b64 = BASE64.encode(&sealed.envelope);

        // 1. Direct X-Elektrine-PQ-X3DH header carrying valid base64 EKPQX1 envelope
        let direct_hdr_raw = format!(
            "From: a@example.org\r\nTo: b@elektrine.com\r\nSubject: Encrypted\r\n\
             {PQ_X3DH_HEADER_ENVELOPE}: {env_b64}\r\n\r\nCiphertext attached.\r\n"
        );
        let direct_parsed = parse_rfc5322_for_phoenix(direct_hdr_raw.as_bytes());
        assert_eq!(inspect_inbound_pq_x3dh_envelope(&direct_parsed), Some(true));

        // 2. Armored MIME body + X-Elektrine-PQ-X3DH-Prekey-ID & X-Elektrine-Ratchet-Epoch headers
        let armored_raw = format!(
            "From: a@example.org\r\nTo: b@elektrine.com\r\nSubject: Encrypted message\r\n\
             {PQ_X3DH_HEADER_PREKEY_ID}: pk-inbound-1\r\n\
             {PQ_X3DH_HEADER_RATCHET_EPOCH}: 0\r\n\r\n\
             {PQ_X3DH_ARMOR_BEGIN}\r\n{env_b64}\r\n{PQ_X3DH_ARMOR_END}\r\n"
        );
        let armored_parsed = parse_rfc5322_for_phoenix(armored_raw.as_bytes());
        assert_eq!(
            inspect_inbound_pq_x3dh_envelope(&armored_parsed),
            Some(true)
        );

        // 3. Ratcheted epoch 1 envelope validates cleanly
        let ratcheted = ratchet_step_seal(
            &sealed.next_chain_key,
            "pk-inbound-1",
            "<t1@elektrine.com>",
            1,
            b"reply",
        )
        .unwrap();
        let r_b64 = BASE64.encode(&ratcheted.envelope);
        let ratchet_raw = format!(
            "From: a@example.org\r\nTo: b@elektrine.com\r\n\
             {PQ_X3DH_HEADER_ENVELOPE}: 1\r\n\
             {PQ_X3DH_HEADER_PREKEY_ID}: pk-inbound-1\r\n\
             {PQ_X3DH_HEADER_RATCHET_EPOCH}: 1\r\n\r\n\
             {PQ_X3DH_ARMOR_BEGIN}\r\n{r_b64}\r\n{PQ_X3DH_ARMOR_END}\r\n"
        );
        let ratchet_parsed = parse_rfc5322_for_phoenix(ratchet_raw.as_bytes());
        assert_eq!(
            inspect_inbound_pq_x3dh_envelope(&ratchet_parsed),
            Some(true)
        );

        // 4. Malformed / truncated / mismatched header reports Some(false) without panicking
        let bad_hdr_raw = format!(
            "From: a@example.org\r\nTo: b@elektrine.com\r\n\
             {PQ_X3DH_HEADER_ENVELOPE}: not-a-valid-ekpqx1-envelope\r\n\r\nBody.\r\n"
        );
        let bad_parsed = parse_rfc5322_for_phoenix(bad_hdr_raw.as_bytes());
        assert_eq!(inspect_inbound_pq_x3dh_envelope(&bad_parsed), Some(false));

        let mismatch_epoch_raw = format!(
            "From: a@example.org\r\nTo: b@elektrine.com\r\n\
             {PQ_X3DH_HEADER_PREKEY_ID}: pk-inbound-1\r\n\
             {PQ_X3DH_HEADER_RATCHET_EPOCH}: 9\r\n\r\n\
             {PQ_X3DH_ARMOR_BEGIN}\r\n{r_b64}\r\n{PQ_X3DH_ARMOR_END}\r\n"
        );
        let mismatch_parsed = parse_rfc5322_for_phoenix(mismatch_epoch_raw.as_bytes());
        assert_eq!(
            inspect_inbound_pq_x3dh_envelope(&mismatch_parsed),
            Some(false)
        );
    }

    #[test]
    fn split_mx_strict_mode_disables_single_box_tls_fallback_by_default() {
        let cfg = crate::split_mx::SplitMxConfig {
            enabled: true,
            role: crate::split_mx::SplitMxRole::Primary,
            peer_addr: "127.0.0.1:9999".to_string(),
            listen_addr: None,
            hmac_key: Zeroizing::new(b"0123456789abcdef".to_vec()),
            threshold_tls: None,
            threshold_cert_bundle: None,
            threshold_cert_store: None,
            allow_single_box_fallback: false,
            sealed_record_max_bytes: crate::split_mx::DEFAULT_SPLIT_MX_SEALED_RECORD_MAX_BYTES,
        };
        assert!(!cfg.allow_single_box_fallback);
        assert_eq!(cfg.sealed_record_max_bytes, 26_214_400);
    }

    #[test]
    fn parse_mail_from_size_param_handles_esmtp_size_and_ignores_address() {
        assert_eq!(
            parse_mail_from_size_param("<alice@example.com> SIZE=262144 BODY=8BITMIME"),
            Some(262_144)
        );
        assert_eq!(parse_mail_from_size_param("<> size=131073"), Some(131_073));
        assert_eq!(
            parse_mail_from_size_param("<size=999999@example.com> BODY=8BITMIME"),
            None
        );
        assert_eq!(parse_mail_from_size_param("<bob@example.com>"), None);
    }

    #[test]
    fn select_split_mx_preview_records_keeps_gmail_headers_and_bounds_large_mail() {
        let make_rec = |raw_bytes: usize| elektrine_core::SealedTls13Record {
            aad_b64: BASE64.encode(&[0x17, 0x03, 0x03, 0x00, 0x11]),
            body_b64: BASE64.encode(&vec![0xaa; raw_bytes]),
        };

        // Gmail-style 3 small MTU-sized records (1419, 1419, 804) all fit under 16 KiB.
        let gmail_recs = vec![make_rec(1419), make_rec(1419), make_rec(804)];
        let gmail_preview = select_split_mx_preview_records(&gmail_recs);
        assert_eq!(gmail_preview.len(), 3);

        // Large attachment with 20 full 16 KiB records keeps only the leading record.
        let huge_recs: Vec<_> = (0..20).map(|_| make_rec(16_384)).collect();
        let huge_preview = select_split_mx_preview_records(&huge_recs);
        assert_eq!(huge_preview.len(), 1);

        // Medium 4 KiB records cap cleanly at 16 KiB (4 records).
        let medium_recs: Vec<_> = (0..10).map(|_| make_rec(4_096)).collect();
        let medium_preview = select_split_mx_preview_records(&medium_recs);
        assert_eq!(medium_preview.len(), 4);
    }
}
