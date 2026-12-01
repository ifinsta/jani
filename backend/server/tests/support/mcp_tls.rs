//! Private, loopback-only TLS integration fixture with ephemeral certificates.
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

pub struct TlsSource {
    pub endpoint: String,
    pub ca: PathBuf,
    pub ca_digest: String,
    listener: Option<TcpListener>,
    tls: Arc<rustls::ServerConfig>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("OpenSSL required for TLS integration");
    assert!(
        output.status.success(),
        "openssl: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

impl TlsSource {
    pub fn new(dir: &Path) -> Self {
        fs::create_dir_all(dir).unwrap();
        openssl(
            dir,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-days",
                "2",
                "-subj",
                "/CN=Jani Test Root",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        openssl(
            dir,
            &[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "leaf.key",
                "-out",
                "leaf.csr",
                "-subj",
                "/CN=127.0.0.1",
            ],
        );
        fs::write(dir.join("leaf.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").unwrap();
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                "leaf.pem",
                "-days",
                "2",
                "-extfile",
                "leaf.ext",
            ],
        );
        openssl(
            dir,
            &[
                "x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der",
            ],
        );
        openssl(
            dir,
            &[
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                "leaf.key",
                "-outform",
                "DER",
                "-out",
                "leaf-key.der",
            ],
        );
        let cert = rustls::pki_types::CertificateDer::from(fs::read(dir.join("leaf.der")).unwrap());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
            fs::read(dir.join("leaf-key.der")).unwrap(),
        );
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("https://{}/mcp", listener.local_addr().unwrap());
        let ca = dir.join("ca.pem");
        let ca_digest = jani_core::types::sha256_hex(&fs::read(&ca).unwrap());
        Self {
            endpoint,
            ca,
            ca_digest,
            listener: Some(listener),
            tls: Arc::new(tls),
            stop: Default::default(),
            worker: None,
        }
    }
    pub fn start<F>(&mut self, handler: F)
    where
        F: Fn(&BTreeMap<String, String>, Value) -> Result<Value, String> + Send + 'static,
    {
        let listener = self.listener.take().unwrap();
        let tls = self.tls.clone();
        let stop = self.stop.clone();
        self.worker = Some(thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let _ = serve(socket, &tls, &handler);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("fixture accept: {e}"),
                }
            }
        }));
    }
}
impl Drop for TlsSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn serve<F>(socket: TcpStream, tls: &Arc<rustls::ServerConfig>, handler: &F) -> Result<(), String>
where
    F: Fn(&BTreeMap<String, String>, Value) -> Result<Value, String>,
{
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let connection = rustls::ServerConnection::new(tls.clone()).map_err(|e| e.to_string())?;
    let mut stream = rustls::StreamOwned::new(connection, socket);
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if line.trim_end() != "POST /mcp HTTP/1.1" {
        return Err("bad path".into());
    }
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("closed".into());
        }
        if line.trim().is_empty() {
            break;
        }
        let (k, v) = line.split_once(':').ok_or("bad header")?;
        headers.insert(k.to_ascii_lowercase(), v.trim().to_owned());
    }
    let length: usize = headers
        .get("content-length")
        .ok_or("length")?
        .parse()
        .map_err(|_| "length")?;
    if length > 128 * 1024 {
        return Err("length".into());
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    let body: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let id = body["id"].clone();
    let (status, response) = match handler(&headers, body) {
        Ok(result) => (
            "200 OK",
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":result}),
        ),
        Err(_) => (
            "403 Forbidden",
            serde_json::json!({"error":"fixture denied"}),
        ),
    };
    let text = response.to_string();
    write!(stream,"HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",text.len()).map_err(|e|e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    stream.conn.send_close_notify();
    let _ = stream.flush();
    Ok(())
}
