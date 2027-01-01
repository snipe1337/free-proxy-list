use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyKind {
    Http,
    Socks4,
    Socks5,
}

impl ProxyKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks4 => "socks4",
            Self::Socks5 => "socks5",
        }
    }
}

#[derive(Clone, Debug)]
struct WorkingProxy {
    kind: ProxyKind,
    addr: SocketAddrV4,
    latency_ms: u64,
}

struct CseLogger {
    lock: Mutex<()>,
}

impl CseLogger {
    const RESET: &'static str = "\x1b[0m";
    const BOLD: &'static str = "\x1b[1m";
    const DIM: &'static str = "\x1b[2m";
    const CYAN: &'static str = "\x1b[36m";
    const MAGENTA: &'static str = "\x1b[35m";
    const YELLOW: &'static str = "\x1b[33m";
    const RED: &'static str = "\x1b[31m";
    const GREEN: &'static str = "\x1b[32m";
    const GRAY: &'static str = "\x1b[90m";

    fn new() -> Self {
        let banner = r#"
        ____ _  ____     __   ______  _____   ______
       / __ `/ / __ `/  / /  / ____/ / ___/  / ____/
  _   / /_/ / / /_/ /  / /  / /      \__ \  / __/
 (_)  \__, /  \__, /  / /  / /___   ___/ / / /___
     /____/  /____/  /_/   \____/  /____/ /_____/
    "#;
        println!("{}{}{}{}", Self::BOLD, Self::MAGENTA, banner, Self::RESET);
        println!(
            "{}{}@ryze.xzy | @ryugabalwani | .gg/cse{}\n",
            Self::DIM,
            Self::GRAY,
            Self::RESET
        );
        Self {
            lock: Mutex::new(()),
        }
    }

    fn timestamp() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let total_secs = now.as_secs() % 86400;
        let millis = now.subsec_millis();
        let h = total_secs / 3600;
        let m = (total_secs % 3600) / 60;
        let s = total_secs % 60;
        format!("{:02}:{:02}:{:02}.{:03}", h, m, s, millis)
    }

    fn log(&self, color: &str, level: &str, msg: &str) {
        let _guard = self.lock.lock().unwrap();
        println!(
            "{}{}{}  {}{}{:<5}{}  {}",
            Self::DIM,
            Self::GRAY,
            Self::timestamp(),
            Self::RESET,
            color,
            Self::BOLD,
            level,
            format!("{}{}", Self::RESET, msg)
        );
    }

    fn prompt(&self, label: &str, default: &str) -> String {
        let _guard = self.lock.lock().unwrap();
        print!(
            "{}{}{}  {}{}{:<5}{}  {}{} [{}]{}: ",
            Self::DIM,
            Self::GRAY,
            Self::timestamp(),
            Self::RESET,
            Self::CYAN,
            Self::BOLD,
            "input",
            Self::RESET,
            label,
            default,
            Self::RESET
        );
        let _ = io::stdout().flush();
        let mut buf = String::new();
        let _ = io::stdin().read_line(&mut buf);
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            default.to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn info(&self, msg: &str) {
        self.log(Self::CYAN, "info", msg);
    }

    fn ok(&self, msg: &str) {
        self.log(Self::GREEN, "ok", msg);
    }

    fn warn(&self, msg: &str) {
        self.log(Self::YELLOW, "warn", msg);
    }

    fn err(&self, msg: &str) {
        self.log(Self::RED, "err", msg);
    }

    fn sys(&self, msg: &str) {
        self.log(Self::MAGENTA, "sys", msg);
    }
}

struct CheckStats {
    total: usize,
    checked: AtomicUsize,
    alive: AtomicUsize,
    http_alive: AtomicUsize,
    socks4_alive: AtomicUsize,
    socks5_alive: AtomicUsize,
}

impl CheckStats {
    fn new(total: usize) -> Self {
        Self {
            total,
            checked: AtomicUsize::new(0),
            alive: AtomicUsize::new(0),
            http_alive: AtomicUsize::new(0),
            socks4_alive: AtomicUsize::new(0),
            socks5_alive: AtomicUsize::new(0),
        }
    }

    fn record_alive(&self, kind: ProxyKind) {
        self.alive.fetch_add(1, Ordering::Relaxed);
        match kind {
            ProxyKind::Http => self.http_alive.fetch_add(1, Ordering::Relaxed),
            ProxyKind::Socks4 => self.socks4_alive.fetch_add(1, Ordering::Relaxed),
            ProxyKind::Socks5 => self.socks5_alive.fetch_add(1, Ordering::Relaxed),
        };
    }
}

struct TargetSpec {
    strict_ip_body: bool,
    http_proxy_req: Vec<u8>,
    http_direct_req: Vec<u8>,
    socks5_connect_req: [u8; 10],
    socks4_connect_req: [u8; 9],
}

impl TargetSpec {
    fn parse(raw: &str) -> Option<(String, u16, String, bool)> {
        let trimmed = raw.trim();
        let is_default = trimmed == "http://api.ipify.org/" || trimmed == "http://api.ipify.org";
        let no_scheme = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed);
        let (host_port, rest) = match no_scheme.find('/') {
            Some(idx) => (&no_scheme[..idx], &no_scheme[idx..]),
            None => (no_scheme, "/"),
        };
        if host_port.is_empty() {
            return None;
        }
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
            None => (host_port.to_string(), 80),
        };
        Some((host, port, rest.to_string(), is_default))
    }

    fn build(host: String, ip: Ipv4Addr, port: u16, path: String, strict_ip_body: bool) -> Self {
        let http_proxy_req = format!(
            "GET http://{}:{}{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
            host, port, path, host
        )
        .into_bytes();
        let http_direct_req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
            path, host
        )
        .into_bytes();
        let oct = ip.octets();
        let p = port.to_be_bytes();
        let socks5_connect_req = [0x05, 0x01, 0x00, 0x01, oct[0], oct[1], oct[2], oct[3], p[0], p[1]];
        let socks4_connect_req = [0x04, 0x01, p[0], p[1], oct[0], oct[1], oct[2], oct[3], 0x00];
        Self {
            strict_ip_body,
            http_proxy_req,
            http_direct_req,
            socks5_connect_req,
            socks4_connect_req,
        }
    }
}

struct ProxyProbe {
    target: TargetSpec,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl ProxyProbe {
    fn new(target: TargetSpec) -> Self {
        Self {
            target,
            connect_timeout: Duration::from_millis(2200),
            io_timeout: Duration::from_millis(4000),
        }
    }

    fn response_looks_valid(&self, buf: &[u8]) -> bool {
        let text = match std::str::from_utf8(buf) {
            Ok(t) => t,
            Err(_) => return false,
        };
        let first_line = text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let proto_ok = parts.next().map(|p| p.starts_with("HTTP/1.")).unwrap_or(false);
        let code = parts.next().and_then(|c| c.parse::<u16>().ok()).unwrap_or(0);
        if !proto_ok || !(200..400).contains(&code) {
            return false;
        }
        if !self.target.strict_ip_body {
            return true;
        }
        let body = match text.split_once("\r\n\r\n") {
            Some((_, b)) => b.trim(),
            None => return false,
        };
        body.parse::<Ipv4Addr>().is_ok()
    }

    async fn read_http_response(&self, stream: &mut TcpStream) -> Option<bool> {
        let mut buf = [0u8; 1024];
        let mut total = 0usize;
        while total < buf.len() {
            let n = timeout(self.io_timeout, stream.read(&mut buf[total..]))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                break;
            }
            total += n;
            if !self.target.strict_ip_body {
                if let Some(pos) = buf[..total].windows(2).position(|w| w == b"\r\n") {
                    if pos > 8 {
                        return Some(self.response_looks_valid(&buf[..total]));
                    }
                }
            } else if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                if total > pos + 4 && self.response_looks_valid(&buf[..total]) {
                    return Some(true);
                }
            }
        }
        Some(self.response_looks_valid(&buf[..total]))
    }

    async fn try_http_with_stream(
        &self,
        proxy: SocketAddrV4,
        mut stream: TcpStream,
        t0: Instant,
    ) -> Option<WorkingProxy> {
        let _ = stream.set_nodelay(true);
        timeout(self.io_timeout, stream.write_all(&self.target.http_proxy_req))
            .await
            .ok()?
            .ok()?;

        if self.read_http_response(&mut stream).await == Some(true) {
            Some(WorkingProxy {
                kind: ProxyKind::Http,
                addr: proxy,
                latency_ms: t0.elapsed().as_millis() as u64,
            })
        } else {
            None
        }
    }

    async fn try_socks5(&self, proxy: SocketAddrV4) -> Option<WorkingProxy> {
        let t0 = Instant::now();
        let mut stream = timeout(self.connect_timeout, TcpStream::connect(SocketAddr::V4(proxy)))
            .await
            .ok()?
            .ok()?;
        let _ = stream.set_nodelay(true);

        timeout(self.io_timeout, stream.write_all(&[0x05, 0x01, 0x00]))
            .await
            .ok()?
            .ok()?;

        let mut greeting = [0u8; 2];
        timeout(self.io_timeout, stream.read_exact(&mut greeting))
            .await
            .ok()?
            .ok()?;
        if greeting != [0x05, 0x00] {
            return None;
        }

        timeout(self.io_timeout, stream.write_all(&self.target.socks5_connect_req))
            .await
            .ok()?
            .ok()?;

        let mut head = [0u8; 4];
        timeout(self.io_timeout, stream.read_exact(&mut head))
            .await
            .ok()?
            .ok()?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return None;
        }

        match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                timeout(self.io_timeout, stream.read_exact(&mut rest))
                    .await
                    .ok()?
                    .ok()?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                timeout(self.io_timeout, stream.read_exact(&mut len))
                    .await
                    .ok()?
                    .ok()?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                timeout(self.io_timeout, stream.read_exact(&mut rest))
                    .await
                    .ok()?
                    .ok()?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                timeout(self.io_timeout, stream.read_exact(&mut rest))
                    .await
                    .ok()?
                    .ok()?;
            }
            _ => return None,
        }

        timeout(self.io_timeout, stream.write_all(&self.target.http_direct_req))
            .await
            .ok()?
            .ok()?;

        if self.read_http_response(&mut stream).await == Some(true) {
            Some(WorkingProxy {
                kind: ProxyKind::Socks5,
                addr: proxy,
                latency_ms: t0.elapsed().as_millis() as u64,
            })
        } else {
            None
        }
    }

    async fn try_socks4(&self, proxy: SocketAddrV4) -> Option<WorkingProxy> {
        let t0 = Instant::now();
        let mut stream = timeout(self.connect_timeout, TcpStream::connect(SocketAddr::V4(proxy)))
            .await
            .ok()?
            .ok()?;
        let _ = stream.set_nodelay(true);

        timeout(self.io_timeout, stream.write_all(&self.target.socks4_connect_req))
            .await
            .ok()?
            .ok()?;

        let mut resp = [0u8; 8];
        timeout(self.io_timeout, stream.read_exact(&mut resp))
            .await
            .ok()?
            .ok()?;
        if resp[0] != 0x00 || resp[1] != 0x5A {
            return None;
        }

        timeout(self.io_timeout, stream.write_all(&self.target.http_direct_req))
            .await
            .ok()?
            .ok()?;

        if self.read_http_response(&mut stream).await == Some(true) {
            Some(WorkingProxy {
                kind: ProxyKind::Socks4,
                addr: proxy,
                latency_ms: t0.elapsed().as_millis() as u64,
            })
        } else {
            None
        }
    }

    async fn check(&self, proxy: SocketAddrV4) -> Option<WorkingProxy> {
        let t0 = Instant::now();
        let stream = timeout(self.connect_timeout, TcpStream::connect(SocketAddr::V4(proxy)))
            .await
            .ok()?
            .ok()?;

        if let Some(http_ok) = self.try_http_with_stream(proxy, stream, t0).await {
            return Some(http_ok);
        }

        let (socks5_res, socks4_res) = tokio::join!(self.try_socks5(proxy), self.try_socks4(proxy));
        socks5_res.or(socks4_res)
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default)
}

fn ip_sort_key(line: &str) -> (u32, String) {
    let hostport = line.rsplit("://").next().unwrap_or(line);
    let host = hostport.split(':').next().unwrap_or("");
    let mut key = u32::MAX;
    let octets: Vec<u32> = host.split('.').filter_map(|o| o.parse().ok()).collect();
    if octets.len() == 4 {
        key = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    }
    (key, hostport.to_string())
}

async fn sort_file_by_ip(path: &Path) {
    let content = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let mut lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    lines.sort_by_key(|l| ip_sort_key(l));
    let mut out = String::with_capacity(content.len());
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    let _ = tokio::fs::write(path, out).await;
}

async fn sort_file_by_latency(path: &Path) {
    let content = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let mut lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    lines.sort_by_key(|l| {
        l.rsplit_once('\t')
            .and_then(|(_, ms)| ms.trim().trim_end_matches("ms").parse::<u64>().ok())
            .unwrap_or(u64::MAX)
    });
    let mut out = String::with_capacity(content.len());
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    let _ = tokio::fs::write(path, out).await;
}

struct ProxyCheckerApp {
    logger: Arc<CseLogger>,
    concurrency: usize,
}

impl ProxyCheckerApp {
    fn new(concurrency: usize) -> Self {
        Self {
            logger: Arc::new(CseLogger::new()),
            concurrency,
        }
    }

    fn resolve_paths() -> Option<(PathBuf, PathBuf)> {
        let mut dir = std::env::current_dir().ok()?;
        loop {
            let input = dir.join("proxies").join("raw").join("all.txt");
            if input.exists() {
                return Some((input, dir.join("proxies").join("checked")));
            }
            if !dir.pop() {
                return None;
            }
        }
    }

    fn load_proxies(path: &Path) -> std::io::Result<Vec<SocketAddrV4>> {
        let content = std::fs::read_to_string(path)?;
        let mut list = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(addr) = trimmed.parse::<SocketAddrV4>() {
                list.push(addr);
            }
        }
        Ok(list)
    }

    async fn resolve_target_ip(host: &str, port: u16) -> Option<Ipv4Addr> {
        let addrs = lookup_host((host, port)).await.ok()?;
        for addr in addrs {
            if let SocketAddr::V4(v4) = addr {
                return Some(*v4.ip());
            }
        }
        None
    }

    async fn run(&self) -> i32 {
        self.logger.sys("ultra fast proxy checker - made by ryze");

        let (input_path, outputs_dir) = match Self::resolve_paths() {
            Some(p) => p,
            None => {
                self.logger.err("missing proxies/raw/all.txt");
                return 1;
            }
        };

        let mut proxies = match Self::load_proxies(&input_path) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                self.logger.err("proxy list is empty");
                return 1;
            }
            Err(e) => {
                self.logger.err(&format!("failed to read {}: {}", input_path.display(), e));
                return 1;
            }
        };

        let slices = env_usize("CHECK_SLICES", 1).max(1);
        let slice = env_usize("CHECK_SLICE", 0) % slices;
        if slices > 1 {
            let before = proxies.len();
            proxies = proxies
                .into_iter()
                .enumerate()
                .filter(|(i, _)| i % slices == slice)
                .map(|(_, a)| a)
                .collect();
            self.logger.info(&format!(
                "slice {}/{} -> {} candidates",
                slice + 1,
                slices,
                proxies.len()
            ));
            let _ = before;
        }

        let limit = env_usize("CHECK_LIMIT", 0);
        if limit > 0 && proxies.len() > limit {
            proxies.truncate(limit);
        }

        let raw_url = match std::env::var("CHECK_URL") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => self.logger.prompt("check url", "http://api.ipify.org/"),
        };
        if raw_url.starts_with("https://") {
            self.logger.warn("https urls are probed over plain http on port 80 unless port is set");
        }
        let (target_host, target_port, target_path, strict_ip_body) = match TargetSpec::parse(&raw_url) {
            Some(parts) => parts,
            None => {
                self.logger.err("invalid url");
                return 1;
            }
        };

        let target_ip = match Self::resolve_target_ip(&target_host, target_port).await {
            Some(ip) => ip,
            None => {
                self.logger.err("failed to resolve check target");
                return 1;
            }
        };

        let total = proxies.len();
        self.logger.info(&format!(
            "loaded {} candidates | target: {}:{}{} | workers: {}",
            total, target_host, target_port, target_path, self.concurrency
        ));

        let stats = Arc::new(CheckStats::new(total));
        let probe = Arc::new(ProxyProbe::new(TargetSpec::build(
            target_host,
            target_ip,
            target_port,
            target_path,
            strict_ip_body,
        )));
        let queue = Arc::new(Mutex::new(proxies.into_iter()));
        let (tx, mut rx) = mpsc::unbounded_channel::<WorkingProxy>();

        let writer_dir = outputs_dir.clone();
        let writer_handle = tokio::spawn(async move {
            let _ = tokio::fs::create_dir_all(&writer_dir).await;
            let f_all = tokio::fs::File::create(writer_dir.join("all.txt")).await.unwrap();
            let f_http = tokio::fs::File::create(writer_dir.join("http.txt")).await.unwrap();
            let f_s4 = tokio::fs::File::create(writer_dir.join("socks4.txt")).await.unwrap();
            let f_s5 = tokio::fs::File::create(writer_dir.join("socks5.txt")).await.unwrap();
            let f_det = tokio::fs::File::create(writer_dir.join("detailed.txt")).await.unwrap();

            let mut w_all = BufWriter::new(f_all);
            let mut w_http = BufWriter::new(f_http);
            let mut w_s4 = BufWriter::new(f_s4);
            let mut w_s5 = BufWriter::new(f_s5);
            let mut w_det = BufWriter::new(f_det);

            let mut flush_tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    maybe_item = rx.recv() => {
                        match maybe_item {
                            Some(item) => {
                                let ip_line = format!("{}\n", item.addr);
                                let det_line = format!("{}://{}\t{}ms\n", item.kind.as_str(), item.addr, item.latency_ms);
                                let _ = w_all.write_all(ip_line.as_bytes()).await;
                                let _ = w_det.write_all(det_line.as_bytes()).await;
                                match item.kind {
                                    ProxyKind::Http => {
                                        let _ = w_http.write_all(ip_line.as_bytes()).await;
                                    }
                                    ProxyKind::Socks4 => {
                                        let _ = w_s4.write_all(ip_line.as_bytes()).await;
                                    }
                                    ProxyKind::Socks5 => {
                                        let _ = w_s5.write_all(ip_line.as_bytes()).await;
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                    _ = flush_tick.tick() => {
                        let _ = w_all.flush().await;
                        let _ = w_http.flush().await;
                        let _ = w_s4.flush().await;
                        let _ = w_s5.flush().await;
                        let _ = w_det.flush().await;
                    }
                }
            }

            let _ = w_all.flush().await;
            let _ = w_http.flush().await;
            let _ = w_s4.flush().await;
            let _ = w_s5.flush().await;
            let _ = w_det.flush().await;

            for name in ["all.txt", "http.txt", "socks4.txt", "socks5.txt"] {
                sort_file_by_ip(&writer_dir.join(name)).await;
            }
            sort_file_by_latency(&writer_dir.join("detailed.txt")).await;
        });

        let done_flag = Arc::new(AtomicBool::new(false));
        let t0 = Instant::now();

        let progress_stats = Arc::clone(&stats);
        let progress_log = Arc::clone(&self.logger);
        let progress_done = Arc::clone(&done_flag);
        let progress_handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if progress_done.load(Ordering::Relaxed) {
                    break;
                }
                let checked = progress_stats.checked.load(Ordering::Relaxed);
                let alive = progress_stats.alive.load(Ordering::Relaxed);
                let secs = t0.elapsed().as_secs_f64().max(0.01);
                let rate = (checked as f64 / secs) as usize;
                let pct = (checked as f64 * 100.0) / (progress_stats.total as f64);
                progress_log.info(&format!(
                    "checked {}/{} ({:.1}%) | alive: {} | {}/s",
                    checked, progress_stats.total, pct, alive, rate
                ));
            }
        });

        let mut workers = Vec::with_capacity(self.concurrency);
        for _ in 0..self.concurrency {
            let q = Arc::clone(&queue);
            let p = Arc::clone(&probe);
            let s = Arc::clone(&stats);
            let t = tx.clone();
            workers.push(tokio::spawn(async move {
                loop {
                    let next = {
                        let mut guard = q.lock().unwrap();
                        guard.next()
                    };
                    let addr = match next {
                        Some(a) => a,
                        None => break,
                    };
                    if let Some(working) = p.check(addr).await {
                        s.record_alive(working.kind);
                        let _ = t.send(working);
                    }
                    s.checked.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        drop(tx);

        for w in workers {
            let _ = w.await;
        }
        done_flag.store(true, Ordering::Relaxed);
        let _ = progress_handle.await;
        let _ = writer_handle.await;

        let elapsed = t0.elapsed().as_secs_f64();
        let alive = stats.alive.load(Ordering::Relaxed);
        let http = stats.http_alive.load(Ordering::Relaxed);
        let s4 = stats.socks4_alive.load(Ordering::Relaxed);
        let s5 = stats.socks5_alive.load(Ordering::Relaxed);
        let rate = (total as f64 / elapsed.max(0.01)) as usize;

        self.logger.ok(&format!(
            "done in {:.2}s ({}/s) | alive: {}/{}",
            elapsed, rate, alive, total
        ));
        self.logger.info(&format!(
            "breakdown: http={}, socks4={}, socks5={}",
            http, s4, s5
        ));
        self.logger.ok(&format!(
            "saved -> {}/all.txt",
            outputs_dir.display()
        ));

        0
    }
}

#[tokio::main]
async fn main() {
    let concurrency = env_usize("CHECK_CONCURRENCY", 4096);
    let code = ProxyCheckerApp::new(concurrency).run().await;
    std::process::exit(code);
}
