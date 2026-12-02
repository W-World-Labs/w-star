use std::process::Command;

fn run_with(env: &[(&str, &str)]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_star-control");
    let mut c = Command::new(bin);
    c.env_remove("STAR_JWT_SECRET")
        .env_remove("STAR_ALLOW_INSECURE_JWT");
    for (k, v) in env {
        c.env(k, v);
    }
    // 不让它真正监听端口：sqlite::memory: 其实会连接成功（内存库总能创建），所以靠它
    // “立即失败”并不可靠——进程会跑到 axum::serve 永久监听并挂死。改用一个不可绑定的
    // TEST-NET-3 地址（RFC 5737，永不属于本机网卡）让 bind 立刻 EADDRNOTAVAIL 失败退出，
    // 从而在“监听之前”确定性地结束进程；JWT 守卫仍在 bind 之前先行触发。
    c.env("STAR_DATABASE_URL", "sqlite::memory:");
    c.env("STAR_LISTEN", "203.0.113.1:8443");
    c.output().expect("spawn star-control")
}

#[test]
fn default_jwt_secret_aborts_startup() {
    let out = run_with(&[]); // 不设 STAR_JWT_SECRET → 默认值
    assert!(!out.status.success(), "默认 JWT 密钥必须导致非零退出");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("JWT secret"), "stderr 应解释 JWT 守卫: {err}");
}

#[test]
fn explicit_allow_insecure_starts() {
    // 设逃生阀 → 不因 JWT 守卫退出（可能因别的原因退，但不是 JWT FATAL）。
    let out = run_with(&[("STAR_ALLOW_INSECURE_JWT", "1")]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("FATAL: JWT"), "逃生阀应放行 JWT 守卫: {err}");
}
