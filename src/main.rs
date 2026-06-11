use std::time::Duration;

const WHOIS_PORT: u16 = 43;
const TIMEOUT_SECS: u64 = 5;

struct DomainResult {
    domain: String,
    available: Option<bool>,
    error: Option<String>,
}

fn whois_server_for(tld: &str) -> &'static str {
    match tld {
        "com" => "whois.verisign-grs.com",
        "net" => "whois.verisign-grs.com",
        "app" => "whois.nic.google",
        "ai" => "whois.nic.ai",
        _ => "whois.iana.org",
    }
}

/// If the primary server DNS lookup fails, ask IANA for the referral and retry once.
fn resolve_whois_server(tld: &str) -> String {
    let primary = whois_server_for(tld).to_string();
    let probe = format!("{}:{}", primary, WHOIS_PORT);
    if std::net::ToSocketAddrs::to_socket_addrs(probe.as_str()).is_ok() {
        return primary;
    }
    // DNS failed — ask IANA for the authoritative whois server
    if let Ok(referral) = iana_referral(tld) {
        return referral;
    }
    primary
}

fn iana_referral(tld: &str) -> Result<String, String> {
    let response = raw_whois("whois.iana.org", tld)?;
    for line in response.lines() {
        let lower = line.trim().to_lowercase();
        if lower.starts_with("whois:") {
            let server = lower["whois:".len()..].trim().to_string();
            if !server.is_empty() {
                return Ok(server);
            }
        }
    }
    Err("no referral found".to_string())
}

fn raw_whois(server: &str, query: &str) -> Result<String, String> {
    use std::io::{BufReader, Read, Write};
    let addr = format!("{}:{}", server, WHOIS_PORT);
    let timeout = Duration::from_secs(TIMEOUT_SECS);
    let mut stream =
        std::net::TcpStream::connect(&addr).map_err(|e| format!("connect error: {e}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream
        .write_all(format!("{}\r\n", query).as_bytes())
        .map_err(|e| format!("write error: {e}"))?;
    let mut raw = Vec::new();
    BufReader::new(stream)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read error: {e}"))?;
    Ok(String::from_utf8_lossy(&raw).to_string())
}

fn effective_tld(domain: &str) -> &str {
    // Use rightmost label to pick whois server
    domain.rsplit('.').next().unwrap_or(domain)
}

fn is_available(response: &str) -> bool {
    let resp_lower = response.to_lowercase();
    resp_lower.contains("no match")
        || resp_lower.contains("not found")
        || resp_lower.contains("no entries found")
        || resp_lower.contains("object does not exist")
}

fn check_domain(domain: &str) -> DomainResult {
    let tld = effective_tld(domain);
    let server = resolve_whois_server(tld);

    match raw_whois(&server, domain) {
        Ok(response) => DomainResult {
            domain: domain.to_string(),
            available: Some(is_available(&response)),
            error: None,
        },
        Err(e) => DomainResult {
            domain: domain.to_string(),
            available: None,
            error: Some(e),
        },
    }
}

fn build_domains(names: &[&str], tlds: &[&str]) -> Vec<String> {
    let mut domains = Vec::new();
    for name in names {
        for tld in tlds {
            domains.push(format!("{}.{}", name, tld));
        }
    }
    domains
}

fn main() {
    let names = ["foo", "bar", "xpto"];
    let tlds = ["app", "com"];

    let domains = build_domains(&names, &tlds);

    println!("{:<25} {}", "DOMAIN", "STATUS");
    println!("{}", "-".repeat(40));

    for domain in &domains {
        let result = check_domain(domain);
        match (result.available, result.error) {
            (Some(true), _) => println!("{:<25} ✅ available", result.domain),
            (Some(false), _) => println!("{:<25} ❌ taken", result.domain),
            (None, Some(err)) => println!("{:<25} ⚠️  error: {}", result.domain, err),
            _ => unreachable!(),
        }
    }
}
