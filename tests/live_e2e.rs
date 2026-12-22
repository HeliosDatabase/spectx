//! Live end-to-end tests for `spectx-proxy` against PostgreSQL 18.4 and HeliosDB-Nano.
//!
//! Marked `#[ignore]` so default `cargo test` stays offline. Run with:
//! - `cargo test --test live_e2e live_pg_ -- --ignored --nocapture`
//! - `SPECTX_NANO_ADDR=127.0.0.1:<port> cargo test --test live_e2e live_nano_ -- --ignored --nocapture`

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use heliosdb_proxy::config::{NodeConfig, NodeRole, ProxyConfig};
use heliosdb_proxy::server::ProxyServer;
use serde_json::Value;
use spectx::proxy::build_spectx_registry;
use spectx::shadow::{open_shadow_backend, ShadowBackendKind, UpstreamConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn free_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
    let a = l.local_addr().expect("local_addr");
    drop(l);
    a
}

async fn send_http(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, HashMap<String, String>, String) {
    let mut sock = TcpStream::connect(addr).await.expect("connect http");
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    sock.write_all(req.as_bytes()).await.expect("write http");
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.expect("read http");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("split http");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdrs = HashMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, hdrs, resp_body.to_string())
}

async fn spawn_spectx(
    upstream: UpstreamConfig,
    kind: ShadowBackendKind,
) -> (
    Arc<ProxyServer>,
    tokio::task::JoinHandle<()>,
    SocketAddr,
    SocketAddr,
    SocketAddr,
    &'static str,
) {
    let pg_addr = free_addr();
    let http_addr = free_addr();
    let mcp_addr = free_addr();
    let admin_addr = free_addr();
    let backend = open_shadow_backend(upstream.clone(), kind)
        .await
        .expect("open shadow backend");
    let backend_name = backend.kind_name();

    let mut cfg = ProxyConfig {
        listen_address: pg_addr.to_string(),
        admin_address: admin_addr.to_string(),
        ..ProxyConfig::default()
    };
    cfg.oads.enabled = true;
    let mut primary = NodeConfig::new(upstream.host.clone(), upstream.port);
    primary.role = NodeRole::Primary;
    primary.weight = 1;
    primary.enabled = true;
    primary.name = Some("primary".into());
    cfg.nodes = vec![primary];
    cfg.http_gateway.enabled = true;
    cfg.http_gateway.listen_address = http_addr.to_string();
    cfg.http_gateway.backend_host = upstream.host.clone();
    cfg.http_gateway.backend_port = upstream.port;
    cfg.http_gateway.backend_user = upstream.user.clone();
    cfg.http_gateway.backend_password = upstream.password.clone();
    cfg.http_gateway.backend_database = Some(upstream.database.clone());
    cfg.mcp.enabled = true;
    cfg.mcp.listen_address = mcp_addr.to_string();
    cfg.mcp.backend_host = upstream.host;
    cfg.mcp.backend_port = upstream.port;
    cfg.mcp.backend_user = upstream.user;
    cfg.mcp.backend_password = upstream.password;
    cfg.mcp.backend_database = Some(upstream.database);
    cfg.mcp.read_only = false;

    let reg = build_spectx_registry(backend);
    let server = Arc::new(
        ProxyServer::new(cfg)
            .expect("build spectx proxy")
            .with_oads_registry(reg),
    );
    let run_srv = Arc::clone(&server);
    let task = tokio::spawn(async move {
        let _ = run_srv.run().await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    (server, task, pg_addr, http_addr, mcp_addr, backend_name)
}

#[tokio::test]
#[ignore]
async fn live_pg_18_spectx_full_lifecycle() {
    let pg_host = std::env::var("SPECTX_PG_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let pg_port: u16 = std::env::var("SPECTX_PG_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25433);
    let pg_user = std::env::var("SPECTX_PG_USER").unwrap_or_else(|_| "bench".into());
    let pg_pass = std::env::var("SPECTX_PG_PASSWORD").unwrap_or_else(|_| "benchpass".into());
    let pg_db = std::env::var("SPECTX_PG_DB").unwrap_or_else(|_| "benchdb".into());

    let upstream = UpstreamConfig {
        host: pg_host.clone(),
        port: pg_port,
        user: pg_user.clone(),
        password: Some(pg_pass.clone()),
        database: pg_db.clone(),
        webhook_url: None,
    };
    let (server, task, proxy_pg, proxy_http, proxy_mcp, backend_name) =
        spawn_spectx(upstream, ShadowBackendKind::Auto).await;
    assert_eq!(backend_name, "postgres-shadow-schema");

    // Direct admin connection for seeding and cleanup.
    let direct_dsn =
        format!("host={pg_host} port={pg_port} user={pg_user} password={pg_pass} dbname={pg_db}");
    let (direct, dconn) = tokio_postgres::connect(&direct_dsn, tokio_postgres::NoTls)
        .await
        .expect("direct pg connect");
    tokio::spawn(async move {
        let _ = dconn.await;
    });
    direct
        .batch_execute(
            "DROP TABLE IF EXISTS spectx_e2e_accounts;
             CREATE TABLE spectx_e2e_accounts (id INT PRIMARY KEY, balance INT NOT NULL);
             INSERT INTO spectx_e2e_accounts VALUES (1, 1000), (2, 500);",
        )
        .await
        .expect("seed table");

    // Connect through spectx-proxy with real tokio-postgres (SCRAM-SHA-256 + Simple + Extended).
    let proxy_dsn = format!(
        "host={} port={} user={pg_user} password={pg_pass} dbname={pg_db}",
        proxy_pg.ip(),
        proxy_pg.port()
    );
    let (client, pconn) = tokio_postgres::connect(&proxy_dsn, tokio_postgres::NoTls)
        .await
        .expect("proxy pg connect");
    tokio::spawn(async move {
        let _ = pconn.await;
    });

    // 1. Simple query: BEGIN PROPOSAL with NO_DDL_DROP + SQL invariant guard.
    client
        .simple_query(
            "BEGIN PROPOSAL 'refund_e2e' TTL '10m' \
             GUARD NO_DDL_DROP \
             GUARD (SELECT SUM(balance) FROM spectx_e2e_accounts) >= 0;",
        )
        .await
        .expect("begin proposal");

    // 2. Rogue DROP TABLE refused with SX002.
    let drop_err = client
        .simple_query("DROP TABLE spectx_e2e_accounts")
        .await
        .expect_err("drop should be blocked");
    assert_eq!(drop_err.code().map(|c| c.code()), Some("SX002"));

    // 3. Isolated UPDATE invisible on prod.
    client
        .simple_query("UPDATE spectx_e2e_accounts SET balance = 750 WHERE id = 1")
        .await
        .expect("isolated update");
    let prod_bal: i32 = direct
        .query_one("SELECT balance FROM spectx_e2e_accounts WHERE id = 1", &[])
        .await
        .expect("prod query")
        .get(0);
    assert_eq!(
        prod_bal, 1000,
        "shadow write must not mutate prod before PROMOTE"
    );

    // 4. Extended protocol prepare+execute runs PROVE PROPOSAL cleanly (single invocation).
    let prove_stmt = client
        .prepare("PROVE PROPOSAL 'refund_e2e'")
        .await
        .expect("prepare prove");
    let prove_rows = client.query(&prove_stmt, &[]).await.expect("exec prove");
    let manifest_text: String = prove_rows[0].get(0);
    let manifest_json: Value = serde_json::from_str(&manifest_text).expect("valid .dpr.json");
    assert_eq!(manifest_json["proposal"], "refund_e2e");

    // 5. PROMOTE PROPOSAL updates prod and writes _spectx_applied_log.
    let promote_msgs = client
        .simple_query("PROMOTE PROPOSAL 'refund_e2e'")
        .await
        .expect("promote proposal");
    assert!(!promote_msgs.is_empty());
    let prod_after: i32 = direct
        .query_one("SELECT balance FROM spectx_e2e_accounts WHERE id = 1", &[])
        .await
        .expect("prod after promote")
        .get(0);
    assert_eq!(prod_after, 750);
    let log_count: i64 = direct
        .query_one(
            "SELECT COUNT(*) FROM _spectx_applied_log WHERE proposal_name = 'refund_e2e'",
            &[],
        )
        .await
        .expect("applied log")
        .get(0);
    assert_eq!(log_count, 1);

    // 6. RACE over HTTP /sql + MCP tools/list.
    let sid = "spectx-race-e2e";
    for (name, val) in [("race_e2e_a", 800), ("race_e2e_b", 1200)] {
        let (st, hdrs, body) = send_http(
            proxy_http,
            "/sql",
            &[("X-OADS-Session", sid)],
            &serde_json::json!({
                "query": format!("BEGIN PROPOSAL '{name}' TTL '5m'")
            })
            .to_string(),
        )
        .await;
        assert_eq!(st, 200, "begin {name}: {body}");
        assert_eq!(
            hdrs.get("x-spectx-backend").map(String::as_str),
            Some("postgres-shadow-schema")
        );
        let (st, _, body) = send_http(
            proxy_http,
            "/sql",
            &[("X-OADS-Session", sid)],
            &serde_json::json!({
                "query": format!("UPDATE spectx_e2e_accounts SET balance = {val} WHERE id = 2")
            })
            .to_string(),
        )
        .await;
        assert_eq!(st, 200, "update {name}: {body}");
    }
    let (st, hdrs, race_body) = send_http(
        proxy_http,
        "/sql",
        &[("X-OADS-Session", sid)],
        &serde_json::json!({
            "query": "RACE 2 PROPOSALS FOR 'race_e2e_' SCORE BY (SELECT balance FROM spectx_e2e_accounts WHERE id = 2) PROMOTE TOP 1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, 200, "race: {race_body}");
    assert_eq!(
        hdrs.get("x-spectx-winner").map(String::as_str),
        Some("race_e2e_b")
    );
    let bal2: i32 = direct
        .query_one("SELECT balance FROM spectx_e2e_accounts WHERE id = 2", &[])
        .await
        .expect("prod bal2")
        .get(0);
    assert_eq!(bal2, 1200);

    // MCP exposes spectx_* tools.
    let (st, _, mcp_list) = send_http(
        proxy_mcp,
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        mcp_list.contains("spectx_begin_proposal"),
        "mcp: {mcp_list}"
    );
    assert!(mcp_list.contains("spectx_race"), "mcp: {mcp_list}");

    // Teardown: drop all test tables and _spectx_* schemas.
    let schemas = direct
        .query(
            "SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE '_spectx_%'",
            &[],
        )
        .await
        .unwrap_or_default();
    for row in schemas {
        let s: String = row.get(0);
        let _ = direct
            .batch_execute(&format!("DROP SCHEMA IF EXISTS \"{s}\" CASCADE"))
            .await;
    }
    let _ = direct
        .batch_execute(
            "DROP TABLE IF EXISTS spectx_e2e_accounts; DROP TABLE IF EXISTS _spectx_applied_log;",
        )
        .await;

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

#[tokio::test]
#[ignore]
async fn live_nano_spectx_branch_lifecycle() {
    let raw = std::env::var("SPECTX_NANO_ADDR").expect("set SPECTX_NANO_ADDR=127.0.0.1:<port>");
    let (host, port_s) = raw.rsplit_once(':').expect("host:port");
    let port: u16 = port_s.parse().expect("port");
    let db = std::env::var("SPECTX_NANO_DB").unwrap_or_else(|_| "postgres".into());
    let user = std::env::var("SPECTX_NANO_USER").unwrap_or_else(|_| "postgres".into());

    let upstream = UpstreamConfig {
        host: host.to_string(),
        port,
        user: user.clone(),
        password: None,
        database: db.clone(),
        webhook_url: None,
    };
    let (server, task, proxy_pg, proxy_http, _proxy_mcp, backend_name) =
        spawn_spectx(upstream, ShadowBackendKind::Auto).await;
    assert_eq!(backend_name, "nano-native-branch");

    let proxy_dsn = format!(
        "host={} port={} user={user} dbname={db}",
        proxy_pg.ip(),
        proxy_pg.port()
    );
    let (client, pconn) = tokio_postgres::connect(&proxy_dsn, tokio_postgres::NoTls)
        .await
        .expect("proxy nano connect");
    tokio::spawn(async move {
        let _ = pconn.await;
    });

    client
        .simple_query(
            "CREATE TABLE nano_e2e_ledger (id INT PRIMARY KEY, balance INT);
             INSERT INTO nano_e2e_ledger VALUES (1, 100);",
        )
        .await
        .expect("seed nano");

    let (st, hdrs, body) = send_http(
        proxy_http,
        "/sql",
        &[("X-OADS-Session", "nano-e2e")],
        r#"{"query":"BEGIN PROPOSAL 'nano_p1' TTL '5m'"}"#,
    )
    .await;
    assert_eq!(st, 200, "nano begin: {body}");
    assert_eq!(
        hdrs.get("x-spectx-backend").map(String::as_str),
        Some("nano-native-branch")
    );

    let (st, _, body) = send_http(
        proxy_http,
        "/sql",
        &[("X-OADS-Session", "nano-e2e")],
        r#"{"query":"UPDATE nano_e2e_ledger SET balance = 250 WHERE id = 1"}"#,
    )
    .await;
    assert_eq!(st, 200, "nano update: {body}");

    let (st, _, body) = send_http(
        proxy_http,
        "/sql",
        &[("X-OADS-Session", "nano-e2e")],
        r#"{"query":"PROVE PROPOSAL 'nano_p1'"}"#,
    )
    .await;
    assert_eq!(st, 200, "nano prove: {body}");
    assert!(body.contains("nano_p1"));

    let (st, _, body) = send_http(
        proxy_http,
        "/sql",
        &[("X-OADS-Session", "nano-e2e")],
        r#"{"query":"PROMOTE PROPOSAL 'nano_p1'"}"#,
    )
    .await;
    assert_eq!(st, 200, "nano promote: {body}");

    let (st, _, body) = send_http(
        proxy_http,
        "/sql",
        &[("X-OADS-Session", "nano-e2e")],
        r#"{"query":"BEGIN PROPOSAL 'nano_p2' TTL '5m'"}"#,
    )
    .await;
    assert_eq!(st, 200, "nano begin p2: {body}");
    let (st, _, body) = send_http(
        proxy_http,
        "/sql",
        &[("X-OADS-Session", "nano-e2e")],
        r#"{"query":"REVERT PROPOSAL 'nano_p2'"}"#,
    )
    .await;
    assert_eq!(st, 200, "nano revert p2: {body}");

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}
