// Simplified Chinese localization: exact-match dictionary + runtime DOM translation.
import { ZH } from "./zh.js";

let lang = "en";
export const setLang = (l) => (lang = l === "zh" ? "zh" : "en");
export const isZh = () => lang === "zh";

const EXTRA = {
  Indexing: "索引中",
  Syncing: "同步中",
  Done: "完成",
  Failed: "失败",
  "Finished with warnings": "完成但有警告",
  "AI write-ups": "AI 自动解析",
  "up to date": "已是最新",
  "Library up to date": "库已是最新",
  "Library empty": "库为空",
};
// Common single-word / short UI labels (the bulk dictionary was built from multi-word strings).
const UI = {
  Home: "首页", Search: "搜索", Browse: "浏览", Learn: "学习", Library: "库", Settings: "设置",
  "Quick access": "快速访问", Domains: "领域", "Bug classes": "漏洞类型", Languages: "语言", Saved: "已保存",
  Sync: "同步", Ask: "提问", "Sync now": "立即同步", "Full rebuild": "全量重建", "Cancel sync": "取消同步",
  "New conversation": "新对话", Close: "关闭", Back: "后退", Forward: "前进",
  Hottest: "最热", Newest: "最新", Oldest: "最早", Updated: "最近更新",
  "Exploit probability": "利用概率", "Severity score": "严重度评分",
  "Recently exploited": "最近被利用", "Recently updated": "最近更新",
  Critical: "严重", High: "高危", Medium: "中危", Low: "低危", NONE: "无", "N/A": "无",
  CRITICAL: "严重", HIGH: "高危", MEDIUM: "中危", LOW: "低危",
  Copy: "复制", Open: "打开", Save: "保存", All: "全部", "Any year": "任意年份",
  Overview: "概览", Exploits: "利用代码", References: "参考", Notes: "笔记", Tools: "工具", Fix: "修复",
  Severity: "严重度", Published: "发布日期", Modified: "修改日期", Vendor: "厂商", Product: "产品",
  Description: "描述", Categories: "分类", Weaknesses: "弱点", Detection: "检测", Mitigation: "缓解",
  "Affected packages": "受影响软件包", "No results": "无结果", "No results.": "无结果",
  "Search vulnerabilities": "搜索漏洞", Loading: "加载中", "Read more": "阅读更多",
  "Products & versions": "产品与版本", "Patch & fix": "补丁与修复", Explanation: "原理说明",
  Affected: "受影响范围", Timeline: "时间线", "Same weakness, already weaponised": "同一弱点，已被武器化",
  "Copy ID": "复制编号", "Save to library": "保存到库", "Send (Enter)": "发送（回车）",
  "Ask the assistant about this vulnerability": "向助手询问这个漏洞",
  "Optional: ask something specific (e.g. how would I exploit this in a CTF?)": "可选：问点具体的（例如 CTF 里怎么利用？）",
  "Recon notes, payloads that worked, flags, links…": "侦察笔记、可用的载荷、flag、链接…",
  "Newest vulnerabilities — hover to pause": "最新漏洞 — 悬停暂停",
  "Open the best available exploit": "打开最佳可用利用",
  "Open the hottest one": "打开最热的一个",
  "Max write-ups per sync": "每次同步最多生成篇数",
  "php, mysql, openssl, nginx, exchange…": "php、mysql、openssl、nginx、exchange…",
  "vulnerability library": "漏洞库", "Local library": "本地库",
  vulns: "漏洞", exploited: "已被利用", "w/ exploit": "有利用",
  VULNERABILITIES: "漏洞", "EXPLOITED IN THE WILD": "已在野利用", "WITH PUBLIC EXPLOIT": "有公开利用",
  CATEGORIES: "分类", "Metasploit-ready": "Metasploit 可用", "Nuclei-detectable": "可被 Nuclei 检测",
  "Learn & practise": "学习与练习", "Trending · high exploitation probability": "趋势 · 高利用概率",
  "Ransomware favourites": "勒索软件常客", "Hall of fame": "名人堂", "Fresh proof-of-concepts": "最新 PoC",
  "Scan it with nuclei": "用 Nuclei 扫描", "Critical this month": "本月严重漏洞", "Trending now": "当前趋势",
  vulnerabilities: "漏洞", "exploited in the wild": "已被在野利用", "with public exploit": "有公开利用",
  "Never (manual only)": "从不（仅手动）", "3 hours": "3 小时", "6 hours": "6 小时", "12 hours": "12 小时", "1 day": "1 天", "3 days": "3 天", "7 days": "7 天",
  categories: "分类", "critical severity": "严重级别", "highest exploit probability": "最高利用概率",
  Latest: "最新", "Latest vulnerabilities": "最新漏洞", "Fresh from the feeds": "情报源最新",
  "Last 24 hours": "最近 24 小时", "Last 7 days": "最近 7 天", "Last 30 days": "最近 30 天",
  "Last 90 days": "最近 90 天", "Last year": "最近一年", "Any time": "不限时间",
  "Newest CVEs and advisories by publish date.": "按发布日期排序的最新 CVE 与公告。",
  "Newest entry in your library:": "库中最新条目：",
  "Narrow by time window, severity or exploitation status.": "可按时间范围、严重级别或利用状态筛选。",
  "Pick Recently updated to see what NVD changed most recently instead.": "选择「最近更新」可查看 NVD 最近修改的漏洞。",
  "NVD API key (optional)": "NVD API 密钥（可选）", "NVD API key": "NVD API 密钥", "a key is saved": "已保存密钥",
};
const D = { ...ZH, ...EXTRA, ...UI };
export const t = (s) => (lang === "zh" ? (D[s] ?? s) : s);

const PATTERNS = [
  [/just now/i, "刚刚"],
  [/(\d+)\s*min ago/i, "$1 分钟前"],
  [/(\d+)\s*h ago/i, "$1 小时前"],
  [/(\d+)\s*d ago/i, "$1 天前"],
  [/(\d+)\s*mo ago/i, "$1 个月前"],
  [/(\d+)\s*y ago/i, "$1 年前"],
  [/(\d[\d,]*)\s+vulnerabilities/i, "$1 个漏洞"],
  [/(\d[\d,]*)\s+exploited/i, "$1 个已被利用"],
  [/(\d[\d,]*)\s+with public exploit/i, "$1 个有公开利用"],
  [/(\d[\d,]*)\s+categories/i, "$1 个分类"],
  [/(\d[\d,]*)\s+records/i, "$1 条记录"],
  [/Syncing · (.+)/, "同步中 · $1"],
  [/classifying (\d+) \/ (\d+)/i, "分类中 $1 / $2"],
  [/downloading (\S+) \/ (\S+) MB/i, "下载中 $1 / $2 MB"],
  [/downloading (\S+) MB/i, "下载中 $1 MB"],
  [/Last sync (.+) · newest (.+)/i, "上次同步 $1 · 最新 $2"],
  [/Last sync (.+)/i, "上次同步 $1"],
  [/Exploited or exploitable vulnerabilities with (.+)/i, "与 $1 相关的可利用漏洞"],
  [/EXPLOITED IN THE WILD · ADDED (.+)/i, "已在野利用 · 添加于 $1"],
  [/ADDED (.+)/i, "添加于 $1"],
  [/\bIndexing\b/g, "索引中"],
  [/\bSyncing\b/g, "同步中"],
  [/\bDownloading\b/g, "下载中"],
  [/\bDone\b/g, "完成"],
  [/\bFailed\b/g, "失败"],
  [/^(\d+\.\d)\s+CRITICAL$/i, "$1 严重"],
  [/^(\d+\.\d)\s+HIGH$/i, "$1 高危"],
  [/^(\d+\.\d)\s+MEDIUM$/i, "$1 中危"],
  [/^(\d+\.\d)\s+LOW$/i, "$1 低危"],
];

function tr(s) {
  if (!isZh()) return s;
  const ex = D[s];
  if (ex != null) return ex;
  let o = s;
  for (const [re, to] of PATTERNS) o = o.replace(re, to);
  return o;
}

const ATTRS = ["placeholder", "title", "aria-label"];
function oneText(n) {
  const v = n.nodeValue;
  if (!v || !v.trim()) return;
  const x = tr(v.trim());
  if (x !== v.trim()) n.nodeValue = v.replace(v.trim(), x);
}
function elAttrs(el) {
  for (const a of ATTRS) {
    const v = el.getAttribute && el.getAttribute(a);
    if (!v) continue;
    const x = tr(v.trim());
    if (x !== v.trim()) el.setAttribute(a, x);
  }
}

export function localize(root = document.body) {
  if (!isZh()) return;
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) oneText(w.currentNode);
  root.querySelectorAll?.("*").forEach(elAttrs);
}

let obs = null;
export function startI18n() {
  if (obs || !isZh()) return;
  obs = new MutationObserver((ms) => {
    for (const m of ms) {
      if (m.type === "characterData") oneText(m.target);
      else
        for (const n of m.addedNodes) {
          if (n.nodeType === 3) oneText(n);
          else if (n.nodeType === 1) {
            elAttrs(n);
            const w = document.createTreeWalker(n, NodeFilter.SHOW_TEXT);
            while (w.nextNode()) oneText(w.currentNode);
            n.querySelectorAll?.("*").forEach(elAttrs);
          }
        }
    }
  });
  obs.observe(document.body, { subtree: true, childList: true, characterData: true });
}
