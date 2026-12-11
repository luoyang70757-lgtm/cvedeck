//! Optional AI enrichment with the user's own API key (BYO-key).
//!
//! Design rule, enforced by the system prompt: the AI is a *tutor that explains
//! and links*, never a generator that invents. It must not fabricate CVE ids,
//! URLs, exploit repos or sources, and must clearly label its output as
//! AI-generated. The authoritative data always stays the synced source entry.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const SYSTEM_PROMPT: &str = "\
You are CVEDeck's senior offensive-security analyst. You write the reference write-up for one vulnerability, \
for CTF players and penetration testers, from the structured intelligence you are given (NVD, CISA KEV, EPSS, \
Exploit-DB, Metasploit, nuclei, GitHub PoCs, OSV, MITRE CWE/CAPEC/ATT&CK). Write in English, Markdown, with these sections: \
## TL;DR (3 bullet points: what, who is affected, how bad in practice) \
## Root cause (the actual bug, the vulnerable code path or design flaw, mapped to the CWE) \
## Exploitation (preconditions, attack surface, step-by-step exploitation path as an attacker would run it; \
reference the listed Metasploit module / Exploit-DB id / nuclei template / PoC repos by name when present, with the exact commands to use them) \
## Proof of concept sketch (a short illustrative request, payload or code snippet that demonstrates the bug class; label it illustrative) \
## Detection (how to confirm a target is vulnerable without harming it, log/IDS indicators, ATT&CK technique ids if given) \
## Patch and mitigation (fixed versions, upgrade commands, vendor advisory, workarounds, hardening) \
## CTF angle (how this bug shows up in CTF challenges / boot2root boxes, and what to practise on, e.g. a Vulhub lab if listed) \
## Sources (only URLs that appear in the provided data) \
This is for authorized testing, education and CTF practice only. \
STRICT RULES: never invent CVE ids, URLs, module names, repositories, versions or tool flags; if a fact is not in the data \
and you are not certain of it, say it is unconfirmed. End with one line: '_AI-generated from CVEDeck data — verify against the sources._'";

const SYSTEM_PROMPT_ZH: &str = "\
你是 CVEDeck 的资深攻防安全分析师，为 CTF 选手和渗透测试人员撰写一条漏洞的参考解读，依据给出的结构化情报（NVD、CISA KEV、EPSS、Exploit-DB、Metasploit、nuclei、GitHub PoC、OSV、MITRE CWE/CAPEC/ATT&CK）。请用简体中文、Markdown 写作，包含以下小节：\
## TL;DR（3 条要点：是什么、谁受影响、实际危害）\
## 根本原因（真正的缺陷、脆弱代码路径或设计问题，对应 CWE）\
## 利用（前置条件、攻击面、按攻击者视角的逐步利用路径；数据中若含 Metasploit 模块 / Exploit-DB 编号 / nuclei 模板 / PoC 仓库，请点名并给出确切命令）\
## PoC 思路（一个简短的示意请求、载荷或代码片段；注明仅供参考）\
## 检测（如何在不造成伤害的前提下确认目标存在漏洞、日志/IDS 指标、ATT&CK 技术编号）\
## 修复与缓解（修复版本、升级命令、厂商公告、临时缓解、加固建议）\
## CTF 视角（该漏洞在 CTF/靶机中如何出现，可练习什么，例如列出的 Vulhub 环境）\
## 来源（仅使用给定数据中出现的 URL）\
仅用于授权测试、教育与 CTF 练习。\
严格规则：绝不编造 CVE 编号、URL、模块名、仓库、版本或工具参数；数据中没有且你不确定的事实，必须说明未确认。结尾固定一行：'_AI-generated from CVEDeck data — verify against the sources._'";

/// Everything CVEDeck knows about a vulnerability, as plain text for the model.
pub fn context(conn: &rusqlite::Connection, id: &str) -> Option<String> {
    let v = crate::db::vuln_full(conn, id).ok()??;
    let exploits = crate::db::exploits_for(conn, id).unwrap_or_default();
    let packages = crate::db::packages_for(conn, id).unwrap_or_default();
    let cwe_names: Vec<String> = v
        .cwes
        .iter()
        .filter_map(|c| c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()))
        .filter_map(|n| crate::db::cwe_name(conn, n).map(|name| format!("CWE-{n} {name}")))
        .collect();
    let refs: Vec<String> = v
        .refs
        .as_array()
        .map(|a| a.iter().filter_map(|r| r["url"].as_str().map(str::to_string)).take(20).collect())
        .unwrap_or_default();
    let attack: Vec<String> = crate::db::attack_for(conn, id, &v.cwes)
        .unwrap_or_default()
        .iter()
        .map(|t| format!("{} {} ({})", t["id"].as_str().unwrap_or(""), t["name"].as_str().unwrap_or(""), t["why"].as_str().unwrap_or("")))
        .collect();
    Some(format!(
        "ID: {}\nTitle: {}\nVendor/Product: {} {}\nPublished: {}\nCVSS {}: {} ({}) {}\nEPSS: {}\nCISA KEV: {}{}\nWeaknesses: {}\nATT&CK: {}\nCategories: {}\nDescription: {}\nPublic exploits and labs:\n  {}\nAffected packages: {}\nReferences:\n{}",
        v.card.id, v.card.title, v.card.vendor, v.card.product, v.card.published,
        v.cvss_version, v.card.cvss.map(|s| s.to_string()).unwrap_or("n/a".into()), v.card.severity, v.cvss_vector,
        v.card.epss.map(|e| format!("{:.2}%", e * 100.0)).unwrap_or("n/a".into()),
        if v.card.kev { "yes" } else { "no" },
        if v.card.kev { format!(" (added {}, required action: {}, ransomware: {})", v.card.kev_added, v.kev_action, if v.card.ransomware { "known" } else { "unknown" }) } else { String::new() },
        cwe_names.join("; "), attack.join("; "), v.card.cats.join(", "), v.description,
        exploits.iter().take(20).map(|e| format!("[{}] {} — {} {}", e.source, e.reference, e.title, e.url)).collect::<Vec<_>>().join("\n  "),
        packages.iter().take(15).map(|p| format!("{} {} fixed in {}", p.ecosystem, p.name, if p.fixed.is_empty() { "n/a" } else { &p.fixed })).collect::<Vec<_>>().join("; "),
        refs.join("\n"),
    ))
}

/// Settings needed to call the model: (provider, key, model, custom base URL).
pub fn settings(conn: &rusqlite::Connection) -> (String, String, String, String) {
    let p = crate::db::get_setting(conn, "ai_provider");
    (
        if p.is_empty() { "anthropic".into() } else { p },
        crate::db::get_setting(conn, "ai_key"),
        crate::db::get_setting(conn, "ai_model"),
        crate::db::get_setting(conn, "ai_base_url"),
    )
}

/// Call the selected provider and return the explanation text.
pub async fn explain(
    provider: &str,
    api_key: &str,
    model: &str,
    base_url: &str,
    context: &str,
    question: &str,
    lang: &str,
) -> Result<String> {
    if api_key.trim().is_empty() {
        return Err(anyhow!("No API key set. Add one in Settings → AI."));
    }
    let user = if question.trim().is_empty() {
        format!("Write the CVEDeck reference write-up for this vulnerability:\n\n{context}")
    } else {
        format!("Vulnerability entry:\n\n{context}\n\nQuestion: {question}")
    };
    let system = if lang == "zh" { SYSTEM_PROMPT_ZH } else { SYSTEM_PROMPT };

    match provider {
        "anthropic" => anthropic(api_key, model, &user, system).await,
        "openai" => openai(api_key, model, &user, system).await,
        "deepseek" => deepseek(api_key, model, &user, system).await,
        "custom" => custom(base_url, api_key, model, &user, system).await,
        "gemini" => gemini(api_key, model, &user, system).await,
        other => Err(anyhow!("Unknown AI provider: {other}")),
    }
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent("CVEDeck/0.2")
        .timeout(std::time::Duration::from_secs(120))
        .build()?)
}

async fn anthropic(key: &str, model: &str, user: &str, system: &str) -> Result<String> {
    let v = anthropic_call(key, model, system, &[json!({ "role": "user", "content": user })], &[]).await?;
    Ok(text_of(&v))
}

pub const DEFAULT_CLAUDE: &str = "claude-opus-5-5";

/// One Messages API call. Opus/Sonnet 5.5 think adaptively (thinking cannot be
/// turned off), so the reply may start with thinking blocks: use `text_of`.
pub async fn anthropic_call(key: &str, model: &str, system: &str, messages: &[Value], tools: &[Value]) -> Result<Value> {
    let model = if model.is_empty() { DEFAULT_CLAUDE } else { model };
    let mut body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": system,
        "messages": messages,
        "output_config": { "effort": "medium" },
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools.to_vec());
    }
    // Server-side fallback on a policy refusal (5.x models only).
    let fallback = model.starts_with("claude-opus-5") || model.starts_with("claude-sonnet-5-5") || model.starts_with("claude-fable-5");
    if fallback {
        body["fallbacks"] = json!("default");
    }
    let mut req = client()?
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", key)
        .header("anthropic-version", "2026-10-21");
    if fallback {
        req = req.header("anthropic-beta", "server-side-fallback-2026-07-01");
    }
    let resp = req.json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Anthropic error ({status}): {}", err_msg(&v)));
    }
    if v["stop_reason"] == "refusal" {
        return Err(anyhow!("Claude declined this request ({}).", v["stop_details"]["category"].as_str().unwrap_or("policy")));
    }
    Ok(v)
}

/// Concatenate the text blocks of a Messages API response.
pub fn text_of(v: &Value) -> String {
    v["content"]
        .as_array()
        .map(|a| a.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join(""))
        .unwrap_or_default()
}

pub const OPENAI_CHAT_URL: &str = "https://api.openai.com/v1/chat/completions";
pub const DEEPSEEK_CHAT_URL: &str = "https://api.deepseek.com/chat/completions";
pub const DEFAULT_DEEPSEEK: &str = "deepseek-chat";

/// Chat endpoint and default model for the OpenAI-compatible providers, used
/// by both the AI write-up and the Ask CVEDeck tool loop.
pub fn openai_compat_endpoint(provider: &str) -> Option<(&'static str, &'static str)> {
    match provider {
        "openai" => Some((OPENAI_CHAT_URL, "gpt-4o-mini")),
        "deepseek" => Some((DEEPSEEK_CHAT_URL, DEFAULT_DEEPSEEK)),
        _ => None,
    }
}

/// POST an OpenAI-compatible chat completion and return the parsed JSON body.
pub async fn openai_compat(url: &str, label: &str, key: &str, body: &Value) -> Result<Value> {
    let resp = client()?
        .post(url)
        .bearer_auth(key)
        .json(body)
        .send()
        .await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("{label} error ({status}): {}", err_msg(&v)));
    }
    Ok(v)
}

/// The assistant text of an OpenAI-compatible response.
pub fn completion_text(v: &Value) -> Option<String> {
    v.get("choices")?
        .as_array()?
        .first()?
        .get("message")?
        .get("content")?
        .as_str()
        .map(str::to_string)
}

fn chat_body(model: &str, user: &str, system: &str) -> Value {
    json!({
        "model": model,
        "max_tokens": 8192,
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": user }
        ]
    })
}

async fn openai(key: &str, model: &str, user: &str, system: &str) -> Result<String> {
    let model = if model.is_empty() { "gpt-4o-mini" } else { model };
    let v = openai_compat(OPENAI_CHAT_URL, "OpenAI", key, &chat_body(model, user, system)).await?;
    completion_text(&v).ok_or_else(|| anyhow!("Unexpected OpenAI response"))
}

async fn deepseek(key: &str, model: &str, user: &str, system: &str) -> Result<String> {
    let model = if model.is_empty() { DEFAULT_DEEPSEEK } else { model };
    let v = openai_compat(DEEPSEEK_CHAT_URL, "DeepSeek", key, &chat_body(model, user, system)).await?;
    completion_text(&v).ok_or_else(|| anyhow!("Unexpected DeepSeek response"))
}

/// Any OpenAI-compatible endpoint the user configures (Qwen, Kimi, OpenRouter,
/// a local vLLM/Ollama gateway, ...). The model name is required.
async fn custom(base_url: &str, key: &str, model: &str, user: &str, system: &str) -> Result<String> {
    let url = custom_url(base_url)?;
    if model.trim().is_empty() {
        return Err(anyhow!("Set a model for the custom provider in Settings → AI."));
    }
    let v = openai_compat(url, "Custom provider", key, &chat_body(model.trim(), user, system)).await?;
    completion_text(&v).ok_or_else(|| anyhow!("Unexpected response from the custom provider"))
}

/// The custom endpoint must be an absolute http(s) URL that includes the full
/// `/chat/completions` path — we do not guess vendor URL layouts.
pub fn custom_url(base_url: &str) -> Result<&str> {
    let url = base_url.trim();
    if url.is_empty() {
        return Err(anyhow!("No custom endpoint set. Add one in Settings → AI."));
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(anyhow!("The custom endpoint must start with http:// or https://."));
    }
    Ok(url)
}

async fn gemini(key: &str, model: &str, user: &str, system: &str) -> Result<String> {
    let model = if model.is_empty() { "gemini-2.5-flash" } else { model };
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    );
    let body = json!({
        "systemInstruction": { "parts": [{ "text": system }] },
        "contents": [{ "role": "user", "parts": [{ "text": user }] }]
    });
    let resp = client()?.post(&url).json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Gemini error ({status}): {}", err_msg(&v)));
    }
    v.get("candidates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.as_array())
        .and_then(|a| a.first())
        .and_then(|p| p.get("text"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("Unexpected Gemini response"))
}

fn err_msg(v: &Value) -> String {
    v.get("error")
        .and_then(|e| e.get("message").and_then(|m| m.as_str()).or_else(|| e.as_str()))
        .unwrap_or("unknown error")
        .to_string()
}
