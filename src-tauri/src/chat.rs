//! "Ask CVEDeck": a chat assistant that answers from the local library through
//! tools, instead of from memory. Anthropic uses the Messages API tool loop;
//! OpenAI and DeepSeek use the OpenAI-compatible function-calling loop.
//!
//! The frontend sends the visible conversation (user/assistant text turns).
//! For the new turn we run a manual tool loop: the model calls the tools below,
//! we execute them against SQLite and send the results back, until it answers.
//! Each tool call is reported to the UI as a "chat-step" event.

use crate::{ai, db, versions};
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::sync::Mutex;

const SYSTEM: &str = "You are the assistant built into CVEDeck, an offline vulnerability library for CTF players and penetration testers. \
The library holds the full NVD history plus CISA KEV, EPSS, Exploit-DB, Metasploit, nuclei, GitHub PoCs, OSV advisories, \
MITRE CWE/CAPEC/ATT&CK and Vulhub labs. Answer from that data: use the tools to look things up before answering \
any question about specific vulnerabilities, products, versions, exploits or categories, and cite the CVE ids you used. \
When you mention a vulnerability write its id plainly (e.g. CVE-2021-44228) so the app can link it. \
For exploitation questions, explain the technique, point to the public exploit / Metasploit module / nuclei template / lab \
recorded in the library, and give the exact commands to use them. This assistant serves education, CTF practice and authorized testing. \
Be direct and practical; use Markdown with short sections, code blocks for commands. Never invent ids, URLs, versions or modules: \
if the library does not have it, say so.";

const SYSTEM_ZH: &str = "你是 CVEDeck 内置的助手，面向 CTF 选手与渗透测试人员；CVEDeck 是一个离线漏洞库，包含完整 NVD 历史，以及 CISA KEV、EPSS、Exploit-DB、Metasploit、nuclei、GitHub PoC、OSV 公告、MITRE CWE/CAPEC/ATT&CK 与 Vulhub 环境。请只依据库内数据回答：涉及具体漏洞、产品、版本、利用或分类的问题，必须先调用工具查询再回答，并引用用到的 CVE 编号。提到漏洞时直接写编号（如 CVE-2021-44228），以便应用生成链接。回答利用相关问题时，说明技术要点，指向库中记录的公开 exploit / Metasploit 模块 / nuclei 模板 / 靶场，并给出确切命令。本助手仅用于教育、CTF 与授权测试。回答应直接、实用，使用 Markdown 分小节，命令用代码块。绝不编造编号、URL、版本或模块；库里没有就直说。所有回答一律使用简体中文。";

fn tools() -> Vec<Value> {
    vec![
        json!({
            "name": "search_vulnerabilities",
            "description": "Full-text search over the library (ids, titles, descriptions, vendors, products, CWE, categories). Returns the best matches with severity, CVSS, EPSS, KEV status and exploit counts. Use filters to narrow: kev (exploited in the wild), exploit (public exploit exists), msf (Metasploit module), rce (remote code execution), category slug (e.g. pwn, web, sqli, lang-php, active-directory), year.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search words; may be empty when filters are enough." },
                    "kev": { "type": "boolean" }, "exploit": { "type": "boolean" }, "msf": { "type": "boolean" }, "rce": { "type": "boolean" },
                    "category": { "type": "string" }, "year": { "type": "integer" },
                    "sort": { "type": "string", "enum": ["heat", "new", "cvss", "epss"] },
                    "limit": { "type": "integer", "description": "1-25, default 10" }
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "get_vulnerability",
            "description": "Everything the library knows about one vulnerability: description, scores, KEV details, weaknesses, ATT&CK techniques, exploits (Exploit-DB, Metasploit modules, nuclei templates, GitHub PoCs, Vulhub labs), affected packages with fixed versions, references.",
            "input_schema": { "type": "object", "properties": { "id": { "type": "string", "description": "CVE-YYYY-NNNN or GHSA/OSV id" } }, "required": ["id"] }
        }),
        json!({
            "name": "product_versions",
            "description": "Vulnerabilities affecting a product, per version, from NVD CPE ranges. Give vendor and product as CPE names (e.g. php/php, oracle/mysql, postgresql/postgresql, apache/http_server, linux/linux_kernel, python/python, openssl/openssl). Without a version: the version table. With a version: the vulnerabilities affecting it.",
            "input_schema": {
                "type": "object",
                "properties": { "vendor": { "type": "string" }, "product": { "type": "string" }, "version": { "type": "string" } },
                "required": ["vendor", "product"]
            }
        }),
        json!({
            "name": "find_product",
            "description": "Find the CPE vendor/product names for a software name (e.g. 'mysql', 'exchange', 'nginx').",
            "input_schema": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] }
        }),
        json!({
            "name": "library_stats",
            "description": "Size of the library and the list of category slugs with counts.",
            "input_schema": { "type": "object", "properties": {} }
        }),
    ]
}

fn card_json(c: &db::Card) -> Value {
    json!({
        "id": c.id, "title": c.title, "published": c.published.get(..10).unwrap_or(""), "severity": c.severity, "cvss": c.cvss,
        "epss": c.epss, "kev": c.kev, "exploitdb": c.n_edb, "metasploit": c.n_msf, "nuclei": c.n_nuclei, "github_poc": c.n_poc,
        "categories": c.cats,
    })
}

fn run_tool(conn: &Connection, name: &str, input: &Value) -> Result<Value> {
    let s = |k: &str| input[k].as_str().unwrap_or("").trim().to_string();
    match name {
        "search_vulnerabilities" => {
            let f = db::Filters {
                kev: input["kev"].as_bool().unwrap_or(false),
                exploit: input["exploit"].as_bool().unwrap_or(false),
                msf: input["msf"].as_bool().unwrap_or(false),
                rce: input["rce"].as_bool().unwrap_or(false),
                category: Some(s("category")).filter(|c| !c.is_empty()),
                year: input["year"].as_i64().map(|y| y as i32),
                sort: Some(s("sort")).filter(|x| !x.is_empty()).unwrap_or_else(|| "heat".into()),
                ..Default::default()
            };
            let limit = input["limit"].as_i64().unwrap_or(10).clamp(1, 25);
            let q = s("query");
            let rows = if q.is_empty() { db::list(conn, &f, 0, limit)?.0 } else { db::search(conn, &q, &f, limit)? };
            Ok(json!({ "results": rows.iter().map(card_json).collect::<Vec<_>>() }))
        }
        "get_vulnerability" => {
            let id = s("id").to_uppercase();
            let ctx = ai::context(conn, &id).ok_or_else(|| anyhow!("{id} is not in the library"))?;
            Ok(json!({ "entry": ctx }))
        }
        "product_versions" => {
            let (vendor, product) = (s("vendor").to_lowercase(), s("product").to_lowercase());
            let idx = versions::load(conn, &vendor, &product)?;
            if idx.vuln_ids.is_empty() {
                return Err(anyhow!("no CPE data for {vendor}/{product}; use find_product first"));
            }
            let version = s("version");
            if version.is_empty() {
                let t = idx.table(conn, 60)?;
                return Ok(json!({ "vendor": vendor, "product": product, "vulnerabilities": idx.vuln_ids.len(), "newest_versions": t }));
            }
            let ids = idx.affecting(&version);
            let mut cards = Vec::new();
            {
                let mut st = conn.prepare_cached("SELECT id FROM vulns WHERE id = ?1")?;
                for id in &ids {
                    if st.exists(params![id])? {
                        cards.push(id.clone());
                    }
                }
            }
            // the hottest 25 with details
            let mut hot = db::cards(
                conn,
                &format!("WHERE v.id IN ({}) ORDER BY v.heat DESC LIMIT 25", cards.iter().map(|i| format!("'{}'", i.replace('\'', ""))).collect::<Vec<_>>().join(",")),
                &[],
            )?;
            hot.truncate(25);
            Ok(json!({ "vendor": vendor, "product": product, "version": version, "affecting": cards.len(), "most_dangerous": hot.iter().map(card_json).collect::<Vec<_>>() }))
        }
        "find_product" => {
            let q = s("name").to_lowercase().replace(' ', "_");
            let mut st = conn.prepare_cached(
                "SELECT vendor, product, n, kev FROM products WHERE product LIKE '%' || ?1 || '%' OR vendor LIKE '%' || ?1 || '%' ORDER BY n DESC LIMIT 12",
            )?;
            let rows: Vec<Value> = st
                .query_map(params![q], |r| Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "vulnerabilities": r.get::<_, i64>(2)?, "kev": r.get::<_, i64>(3)? })))?
                .filter_map(|x| x.ok())
                .collect();
            Ok(json!({ "products": rows }))
        }
        "library_stats" => {
            let st = db::stats(conn)?;
            let cats: Vec<Value> = db::category_counts(conn)?.into_iter().map(|(k, n, x)| json!({ "slug": k, "vulnerabilities": n, "with_exploit": x })).collect();
            Ok(json!({ "stats": st, "categories": cats }))
        }
        _ => Err(anyhow!("unknown tool {name}")),
    }
}

/// OpenAI-style function definitions mirroring `tools()`.
fn openai_tools() -> Vec<Value> {
    tools()
        .into_iter()
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t["name"].clone(),
                    "description": t["description"].clone(),
                    "parameters": t["input_schema"].clone(),
                }
            })
        })
        .collect()
}

/// Run one assistant turn. `history` is [{role, content: string}, ...] ending with the user message.
pub async fn turn(db: &Mutex<Connection>, history: Vec<Value>, step: impl Fn(&str, &Value)) -> Result<String> {
    let (provider, key, model, base_url, lang) = {
        let conn = db.lock().map_err(|_| anyhow!("database busy"))?;
        let (p, k, m, b) = ai::settings(&conn);
        (p, k, m, b, crate::db::get_setting(&conn, "ui_lang"))
    };
    if key.trim().is_empty() {
        return Err(anyhow!("No API key set. Choose a provider and paste a key in Settings → AI."));
    }
    let history: Vec<Value> = history
        .into_iter()
        .filter(|m| (m["role"] == "user" || m["role"] == "assistant") && m["content"].as_str().is_some_and(|c| !c.trim().is_empty()))
        .map(|m| json!({ "role": m["role"], "content": m["content"] }))
        .collect();
    if history.last().map(|m| m["role"] != "user").unwrap_or(true) {
        return Err(anyhow!("empty question"));
    }
    let system = if lang == "zh" { SYSTEM_ZH } else { SYSTEM };
    match provider.as_str() {
        "anthropic" => anthropic_turn(db, &key, &model, history, system, step).await,
        "openai" | "deepseek" | "custom" => {
            openai_turn(db, &provider, &key, &model, &base_url, history, system, step).await
        }
        other => Err(anyhow!(
            "Ask CVEDeck supports Anthropic, OpenAI, DeepSeek and any OpenAI-compatible custom endpoint (current provider: {other}). Change it in Settings → AI."
        )),
    }
}

async fn anthropic_turn(
    db: &Mutex<Connection>,
    key: &str,
    model: &str,
    mut messages: Vec<Value>,
    system: &str,
    step: impl Fn(&str, &Value),
) -> Result<String> {
    let tools = tools();
    for _ in 0..10 {
        let resp = ai::anthropic_call(key, model, system, &messages, &tools).await?;
        let content = resp["content"].clone();
        // Append the full content (thinking + tool_use blocks) unchanged.
        messages.push(json!({ "role": "assistant", "content": content }));
        if resp["stop_reason"] != "tool_use" {
            return Ok(ai::text_of(&resp));
        }
        let mut results = Vec::new();
        for b in content.as_array().into_iter().flatten().filter(|b| b["type"] == "tool_use") {
            let name = b["name"].as_str().unwrap_or("");
            step(name, &b["input"]);
            let out = {
                let conn = db.lock().map_err(|_| anyhow!("database busy"))?;
                run_tool(&conn, name, &b["input"])
            };
            results.push(match out {
                Ok(v) => json!({ "type": "tool_result", "tool_use_id": b["id"], "content": v.to_string() }),
                Err(e) => json!({ "type": "tool_result", "tool_use_id": b["id"], "content": e.to_string(), "is_error": true }),
            });
        }
        messages.push(json!({ "role": "user", "content": results }));
    }
    Err(anyhow!("The assistant needed too many lookups; try a narrower question."))
}

async fn openai_turn(
    db: &Mutex<Connection>,
    provider: &str,
    key: &str,
    model: &str,
    base_url: &str,
    history: Vec<Value>,
    system: &str,
    step: impl Fn(&str, &Value),
) -> Result<String> {
    let (url, default_model, label) = match provider {
        "custom" => (ai::custom_url(base_url)?, "", "Custom provider"),
        _ => {
            let Some((url, default_model)) = ai::openai_compat_endpoint(provider) else {
                return Err(anyhow!("No chat endpoint for provider {provider}"));
            };
            (url, default_model, if provider == "deepseek" { "DeepSeek" } else { "OpenAI" })
        }
    };
    if provider == "custom" && model.trim().is_empty() {
        return Err(anyhow!("Set a model for the custom provider in Settings → AI."));
    }
    let model = if model.trim().is_empty() { default_model } else { model.trim() };
    let tools = openai_tools();
    let mut messages: Vec<Value> = Vec::with_capacity(history.len() + 2);
    messages.push(json!({ "role": "system", "content": system }));
    messages.extend(history);
    for _ in 0..10 {
        let body = json!({
            "model": model,
            "max_tokens": 8192,
            "messages": messages,
            "tools": tools,
        });
        let v = ai::openai_compat(url, label, key, &body).await?;
        let msg = v["choices"]
            .as_array()
            .and_then(|c| c.first())
            .and_then(|c| c.get("message"))
            .cloned()
            .ok_or_else(|| anyhow!("Unexpected {label} response"))?;
        let calls: Vec<Value> = msg["tool_calls"].as_array().cloned().unwrap_or_default();
        if calls.is_empty() {
            return ai::completion_text(&v)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("{label} returned an empty answer"));
        }
        let mut assistant = json!({ "role": "assistant", "content": msg["content"].clone(), "tool_calls": calls });
        if assistant["content"].is_null() {
            assistant["content"] = json!("");
        }
        messages.push(assistant);
        for call in &calls {
            let name = call["function"]["name"].as_str().unwrap_or("");
            let args: Value = call["function"]["arguments"]
                .as_str()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_else(|| json!({}));
            step(name, &args);
            let out = {
                let conn = db.lock().map_err(|_| anyhow!("database busy"))?;
                run_tool(&conn, name, &args)
            };
            let content = match out {
                Ok(v) => v.to_string(),
                Err(e) => format!("Error: {e}"),
            };
            messages.push(json!({
                "role": "tool",
                "tool_call_id": call["id"].as_str().unwrap_or(""),
                "content": content,
            }));
        }
    }
    Err(anyhow!("The assistant needed too many lookups; try a narrower question."))
}
