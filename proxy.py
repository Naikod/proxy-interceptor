import html
import io
import json
import mimetypes
import re
import socket
import threading
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mitmproxy import http

WEB_HOST = "0.0.0.0"
WEB_PORT = 8081
MAX_LOGS = 200
MAX_BODY_CHARS = 100000

WATCH_PATH_PATTERN = re.compile(r"^/student/exams/[^/]+/watch/?$")
IMG_SRC_PATTERN = re.compile(r'<img[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
IMG_TAG_PATTERN = re.compile(r'<img[^>]+src=["\']([^"\']+)["\'][^>]*>', re.IGNORECASE)
BLOCK_WATCH_ENABLED = True

LOGS = []
FLOW_INDEX = {}
MEDIA_CACHE = {}
LAST_AUTH_HEADERS = {}
STATE_LOCK = threading.Lock()


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def clean_html_text(raw_html: str | None) -> str:
    if not raw_html:
        return ""
    text = str(raw_html)
    text = IMG_TAG_PATTERN.sub(lambda m: f" [Gambar: {m.group(1)}] ", text)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</p\s*>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def parse_exam_take_questions(parsed_obj: dict) -> str:
    questions = (
        parsed_obj.get("props", {})
        .get("attempt", {})
        .get("questions", [])
    )
    if not isinstance(questions, list) or not questions:
        return ""

    blocks = []
    for idx, q in enumerate(questions, start=1):
        if not isinstance(q, dict):
            continue
        q_no = q.get("no", idx)
        q_text = clean_html_text(q.get("body"))
        lines = [f"{q_no}. {q_text}"]

        options = q.get("options") or []
        if isinstance(options, list) and options:
            for opt in options:
                if isinstance(opt, dict):
                    opt_text = clean_html_text(opt.get("body"))
                    lines.append(f"   - {opt_text}")
        elif q.get("text") is not None or q.get("answer") is not None:
            lines.append("   - (Jawaban isian / essay)")

        blocks.append("\n".join(lines))

    return "\n\n".join(blocks)


def detect_image_ext(data: bytes, content_type: str) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return ".webp"
    if b"<svg" in data[:300].lower():
        return ".svg"

    ctype = (content_type or "").split(";")[0].strip().lower()
    guessed = mimetypes.guess_extension(ctype) if ctype else None
    if guessed == ".jpe":
        return ".jpg"
    return guessed or ".png"


def cache_media_if_image(flow: http.HTTPFlow) -> None:
    if not flow.response or flow.response.status_code != 200:
        return

    clean_path = flow.request.path.split("?", 1)[0]
    ctype = flow.response.headers.get("content-type", "").lower()
    raw_bytes = flow.response.content or b""

    if not raw_bytes:
        return

    if clean_path.startswith("/media/") or ctype.startswith("image/"):
        ext = detect_image_ext(raw_bytes, ctype)
        final_ctype = ctype.split(";")[0].strip() or f"image/{ext.lstrip('.')}"
        with STATE_LOCK:
            MEDIA_CACHE[clean_path] = {
                "bytes": raw_bytes,
                "ctype": final_ctype,
                "ext": ext,
            }


def remember_request_headers(flow: http.HTTPFlow) -> None:
    host = flow.request.pretty_host
    headers = {}
    for k in ("cookie", "user-agent", "authorization", "x-csrf-token", "referer"):
        val = flow.request.headers.get(k)
        if val:
            headers[k] = val
    if headers:
        with STATE_LOCK:
            LAST_AUTH_HEADERS[host] = {
                "scheme": flow.request.scheme,
                "headers": headers,
            }


def fetch_media_bytes(host: str, img_path: str) -> dict | None:
    clean_path = img_path.split("?", 1)[0]
    with STATE_LOCK:
        cached = MEDIA_CACHE.get(clean_path)
        if cached:
            return cached
        host_ctx = LAST_AUTH_HEADERS.get(host)

    if img_path.startswith(("http://", "https://")):
        target_url = img_path
    elif host_ctx:
        target_url = f"{host_ctx['scheme']}://{host}{img_path}"
    else:
        return None

    req_headers = dict(host_ctx["headers"]) if host_ctx else {}
    req = urllib.request.Request(target_url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw_bytes = resp.read()
            ctype = resp.headers.get("Content-Type", "image/png")
            if raw_bytes:
                ext = detect_image_ext(raw_bytes, ctype)
                entry = {
                    "bytes": raw_bytes,
                    "ctype": ctype.split(";")[0].strip() or "image/png",
                    "ext": ext,
                }
                with STATE_LOCK:
                    MEDIA_CACHE[clean_path] = entry
                return entry
    except Exception:
        return None
    return None


def is_watch_request(flow: http.HTTPFlow) -> bool:
    clean_path = flow.request.path.split("?", 1)[0]
    return bool(WATCH_PATH_PATTERN.match(clean_path))


def extract_exam_take_data(raw_text: str | None) -> tuple[bool, list[dict], str]:
    if not raw_text:
        return False, [], ""

    is_exam_take = False
    images = []
    parsed_questions_text = ""
    seen = set()

    try:
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict) and parsed.get("component") == "Student/ExamTake":
            is_exam_take = True
            parsed_questions_text = parse_exam_take_questions(parsed)
            questions = (
                parsed.get("props", {})
                .get("attempt", {})
                .get("questions", [])
            )
            if isinstance(questions, list):
                for q in questions:
                    if not isinstance(q, dict):
                        continue
                    q_no = q.get("no", "?")
                    body_html = q.get("body") or ""
                    for idx, src in enumerate(IMG_SRC_PATTERN.findall(body_html), start=1):
                        key = (q_no, src)
                        if key in seen:
                            continue
                        seen.add(key)
                        base_id = src.split("?", 1)[0].rstrip("/").split("/")[-1] or f"img_{idx}"
                        images.append({
                            "no": q_no,
                            "src": src,
                            "base_name": f"soal_{int(q_no):02d}_{base_id}" if isinstance(q_no, int) else f"soal_{q_no}_{base_id}",
                        })
    except Exception:
        pass

    if not is_exam_take and re.search(r'"component"\s*:\s*"Student/ExamTake"', raw_text):
        is_exam_take = True
        for idx, src in enumerate(IMG_SRC_PATTERN.findall(raw_text), start=1):
            if src in seen:
                continue
            seen.add(src)
            base_id = src.split("?", 1)[0].rstrip("/").split("/")[-1] or f"img_{idx}"
            images.append({
                "no": idx,
                "src": src,
                "base_name": f"gambar_{idx:02d}_{base_id}",
            })

    return is_exam_take, images, parsed_questions_text


def format_text_or_json(raw_text: str | None, fallback_query: dict | None = None) -> str:
    if raw_text:
        trimmed = raw_text[:MAX_BODY_CHARS]
        suffix = f"\n... [terpotong, total {len(raw_text)} karakter]" if len(raw_text) > MAX_BODY_CHARS else ""
        try:
            parsed = json.loads(trimmed)
            return json.dumps(parsed, indent=2, ensure_ascii=False) + suffix
        except Exception:
            return trimmed + suffix

    if fallback_query:
        return json.dumps(dict(fallback_query), indent=2, ensure_ascii=False)

    return "(kosong)"


def add_request_log(flow: http.HTTPFlow, blocked: bool = False) -> None:
    method = flow.request.method.upper()
    if method not in ("GET", "POST"):
        return

    req_body = flow.request.get_text(strict=False)
    pinned, images, parsed_questions = extract_exam_take_data(req_body)

    entry = {
        "id": id(flow),
        "time": datetime.now().strftime("%H:%M:%S"),
        "method": method,
        "host": flow.request.pretty_host,
        "url": flow.request.pretty_url,
        "status": "BLOCKED (403)" if blocked else "PENDING",
        "pinned": pinned,
        "images": images,
        "parsed_questions": parsed_questions,
        "is_watch": is_watch_request(flow),
        "payload": format_text_or_json(req_body, dict(flow.request.query) if flow.request.query else None),
        "response": "Blocked by proxy (403)" if blocked else "(menunggu response...)",
    }

    with STATE_LOCK:
        LOGS.insert(0, entry)
        FLOW_INDEX[id(flow)] = entry
        if len(LOGS) > MAX_LOGS:
            removed = LOGS.pop()
            FLOW_INDEX.pop(removed["id"], None)


def update_response_log(flow: http.HTTPFlow) -> None:
    flow_id = id(flow)
    with STATE_LOCK:
        entry = FLOW_INDEX.get(flow_id)
        if not entry or not flow.response:
            return
        if str(entry["status"]).startswith("BLOCKED"):
            return

        content_type = flow.response.headers.get("content-type", "").lower()
        if any(t in content_type for t in ("image/", "video/", "audio/", "application/octet-stream", "application/pdf", "font/")):
            size = len(flow.response.content or b"")
            resp_text = f"[Binary response: {content_type or 'unknown'}, {size} bytes]"
        else:
            raw_resp = flow.response.get_text(strict=False)
            resp_text = format_text_or_json(raw_resp)

            is_exam_take, images, parsed_questions = extract_exam_take_data(raw_resp)
            if is_exam_take:
                entry["pinned"] = True
                if images:
                    entry["images"] = images
                if parsed_questions:
                    entry["parsed_questions"] = parsed_questions

        entry["status"] = str(flow.response.status_code)
        entry["response"] = resp_text


HTML_PAGE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Proxy GET/POST + ExamTake Parser</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 12px; background: #111827; color: #f9fafb; }
    .top { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
    .bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; padding: 10px; background: #1f2937; border: 1px solid #374151; border-radius: 8px; }
    input, select, button, a.btn { padding: 8px 10px; border-radius: 6px; border: 1px solid #374151; background: #1f2937; color: #f9fafb; font-size: 13px; text-decoration: none; display: inline-block; }
    button, a.btn { cursor: pointer; background: #2563eb; border-color: #2563eb; font-weight: bold; }
    button.secondary { background: #374151; border-color: #4b5563; }
    button.disallow { background: #dc2626; border-color: #dc2626; }
    button.allow { background: #059669; border-color: #059669; }
    button.gemini { background: #4f46e5; border-color: #6366f1; }
    button.active-filter { outline: 2px solid #f59e0b; }
    .section-title { font-size: 13px; font-weight: bold; color: #fbbf24; margin: 10px 0 6px 0; }
    .card { background: #1f2937; border: 1px solid #374151; border-radius: 8px; padding: 12px; margin-bottom: 10px; }
    .card.pinned { border-color: #f59e0b; box-shadow: 0 0 0 1px rgba(245, 158, 11, 0.35); }
    .meta { display: flex; justify-content: space-between; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; }
    .badge { padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }
    .GET { background: #065f46; color: #a7f3d0; }
    .POST { background: #92400e; color: #fde68a; }
    .pin-badge { padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: bold; background: #78350f; color: #fde68a; }
    .status { font-size: 12px; padding: 2px 7px; border-radius: 4px; background: #374151; color: #e5e7eb; }
    .status-2xx { background: #064e3b; color: #6ee7b7; }
    .status-4xx, .status-5xx, .status-blocked { background: #7f1d1d; color: #fca5a5; }
    .url { font-size: 13px; word-break: break-all; color: #93c5fd; margin-bottom: 10px; }
    .img-box { background: #0f172a; border: 1px solid #334155; border-radius: 6px; padding: 10px; margin: 8px 0; }
    .img-box-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
    .img-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 8px; }
    .img-item { background: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 8px; display: flex; flex-direction: column; gap: 6px; }
    .img-item img { max-width: 100%; max-height: 90px; object-fit: contain; background: #ffffff; border-radius: 4px; padding: 4px; }
    .img-label { font-size: 11px; color: #cbd5e1; word-break: break-all; }
    .dl-btn { padding: 5px 8px; font-size: 12px; background: #0284c7; border-color: #0284c7; text-align: center; }
    .dl-all-btn { padding: 6px 10px; font-size: 12px; background: #d97706; border-color: #d97706; }
    .sec-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin: 8px 0 4px 0; font-size: 12px; color: #d1d5db; font-weight: bold; }
    .btn-group { display: flex; gap: 6px; flex-wrap: wrap; }
    pre { background: #0f172a; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; margin: 0; white-space: pre-wrap; word-break: break-word; max-height: 240px; }
    .copy-btn { padding: 4px 9px; font-size: 12px; background: #059669; border-color: #059669; }
    .copy-q { background: #d97706; border-color: #d97706; }
    .copy-resp { background: #7c3aed; border-color: #7c3aed; }
  </style>
</head>
<body>
  <div class="bar">
    <button id="watchToggleBtn" class="disallow" onclick="toggleWatchBlock()">/watch: DISALLOW (403)</button>
    <button id="examTakeFilterBtn" class="secondary" onclick="toggleExamTakeFilter()">Filter: Student/ExamTake</button>
    <button class="gemini" onclick="openGeminiTab()">Buka Gemini (Tab Baru)</button>
  </div>

  <div class="top">
    <select id="methodFilter" onchange="render()">
      <option value="ALL">ALL (GET & POST)</option>
      <option value="POST">POST</option>
      <option value="GET">GET</option>
    </select>
    <input id="searchInput" type="text" placeholder="Filter host / url / payload / response..." oninput="render()" style="flex:1; min-width: 160px;" />
    <button class="secondary" onclick="clearLogs()">Clear</button>
  </div>

  <div id="pinnedSection" style="display:none;">
    <div class="section-title">PINNED (Student/ExamTake)</div>
    <div id="pinnedList"></div>
  </div>

  <div class="section-title">ALL LOGS</div>
  <div id="list"></div>

  <script>
    let allLogs = [];
    let blockWatch = true;
    let examTakeOnly = false;
    let lastRenderHash = "";

    function openGeminiTab() {
      window.open("https://gemini.google.com", "_blank", "noopener,noreferrer");
    }

    async function fetchState() {
      try {
        const res = await fetch("/api/state", { cache: "no-store" });
        const st = await res.json();
        blockWatch = Boolean(st.block_watch);
        updateWatchButton();
      } catch (e) {}
    }

    function updateWatchButton() {
      const btn = document.getElementById("watchToggleBtn");
      if (blockWatch) {
        btn.textContent = "/watch: DISALLOW (403)";
        btn.className = "disallow";
      } else {
        btn.textContent = "/watch: ALLOW (PASS)";
        btn.className = "allow";
      }
    }

    async function toggleWatchBlock() {
      const nextVal = !blockWatch;
      const res = await fetch("/api/watch-mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ block_watch: nextVal })
      });
      const data = await res.json();
      blockWatch = Boolean(data.block_watch);
      updateWatchButton();
    }

    function toggleExamTakeFilter() {
      examTakeOnly = !examTakeOnly;
      const btn = document.getElementById("examTakeFilterBtn");
      btn.className = examTakeOnly ? "secondary active-filter" : "secondary";
      btn.textContent = examTakeOnly ? "Filter: Student/ExamTake (ON)" : "Filter: Student/ExamTake";
      lastRenderHash = "";
      render();
    }

    async function fetchLogs() {
      try {
        const res = await fetch("/api/logs", { cache: "no-store" });
        allLogs = await res.json();
        render();
      } catch (e) {}
    }

    function copyText(text, btn) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => {
          const old = btn.textContent;
          btn.textContent = "Copied!";
          setTimeout(() => btn.textContent = old, 1000);
        }).catch(() => fallbackCopy(text, btn));
      } else {
        fallbackCopy(text, btn);
      }
    }

    function fallbackCopy(text, btn) {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      const old = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => btn.textContent = old, 1000);
    }

    function escapeHtml(str) {
      return String(str).replace(/[&<>"']/g, m => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
      }[m]));
    }

    function statusClass(st) {
      if (String(st).startsWith("BLOCKED")) return "status status-blocked";
      if (/^2\d\d$/.test(st)) return "status status-2xx";
      if (/^[45]\d\d$/.test(st)) return "status status-4xx";
      return "status";
    }

    function imagesSectionHtml(item) {
      if (!item.images || item.images.length === 0) return "";
      const zipUrl = `/api/download-all-images?log_id=${encodeURIComponent(item.id)}`;
      const itemsHtml = item.images.map(img => {
        const previewUrl = `/api/image?host=${encodeURIComponent(item.host)}&src=${encodeURIComponent(img.src)}&name=${encodeURIComponent(img.base_name)}&download=0`;
        const dlUrl = `/api/image?host=${encodeURIComponent(item.host)}&src=${encodeURIComponent(img.src)}&name=${encodeURIComponent(img.base_name)}&download=1`;
        return `
          <div class="img-item">
            <img src="${previewUrl}" alt="Soal ${escapeHtml(img.no)}" loading="lazy" />
            <div class="img-label">Soal #${escapeHtml(img.no)} (${escapeHtml(img.base_name)})</div>
            <a class="btn dl-btn" href="${dlUrl}">Download Gambar</a>
          </div>
        `;
      }).join("");

      return `
        <div class="img-box">
          <div class="img-box-head">
            <span style="font-size:12px; font-weight:bold; color:#38bdf8;">GAMBAR SOAL (${item.images.length} gambar)</span>
            <a class="btn dl-all-btn" href="${zipUrl}">Download Semua (${item.images.length} ZIP)</a>
          </div>
          <div class="img-grid">${itemsHtml}</div>
        </div>
      `;
    }

    function parsedQuestionsHtml(item) {
      if (!item.parsed_questions) return "";
      return `
        <div class="sec-head">
          <span>SOAL & JAWABAN TERPARSE</span>
          <button class="copy-btn copy-q" data-type="questions">Copy Pertanyaan</button>
        </div>
        <pre>${escapeHtml(item.parsed_questions)}</pre>
      `;
    }

    function cardHtml(item, idx, listName) {
      const pinBadge = item.pinned ? '<span class="pin-badge">PINNED: ExamTake</span>' : "";
      return `
        <div class="card ${item.pinned ? "pinned" : ""}">
          <div class="meta">
            <div>
              <span class="badge ${item.method}">${item.method}</span>
              <span class="${statusClass(item.status)}">${escapeHtml(item.status)}</span>
              ${pinBadge}
              <span>${escapeHtml(item.time)}</span>
            </div>
          </div>
          <div class="url">${escapeHtml(item.url)}</div>

          ${imagesSectionHtml(item)}
          ${parsedQuestionsHtml(item)}

          <div class="sec-head">
            <span>REQUEST PAYLOAD</span>
            <div class="btn-group">
              <button class="copy-btn" data-list="${listName}" data-type="payload" data-idx="${idx}">Copy Payload</button>
              <button class="copy-btn copy-resp" data-list="${listName}" data-type="response" data-idx="${idx}">Copy Response</button>
            </div>
          </div>
          <pre>${escapeHtml(item.payload)}</pre>

          <div class="sec-head">
            <span>RESPONSE BODY</span>
          </div>
          <pre>${escapeHtml(item.response)}</pre>
        </div>
      `;
    }

    function bindCopyEvents(container, sourceArray) {
      container.querySelectorAll(".copy-btn").forEach(btn => {
        const idx = Number(btn.getAttribute("data-idx"));
        const type = btn.getAttribute("data-type");
        btn.addEventListener("click", () => {
          let val = sourceArray[idx].payload;
          if (type === "response") val = sourceArray[idx].response;
          else if (type === "questions") val = sourceArray[idx].parsed_questions || "";
          copyText(val, btn);
        });
      });
    }

    function render() {
      const method = document.getElementById("methodFilter").value;
      const q = document.getElementById("searchInput").value.toLowerCase();

      const filtered = allLogs.filter(item => {
        if (method !== "ALL" && item.method !== method) return false;
        if (examTakeOnly && !item.pinned) return false;
        if (!q) return true;
        return (
          item.url.toLowerCase().includes(q) ||
          item.host.toLowerCase().includes(q) ||
          item.payload.toLowerCase().includes(q) ||
          item.response.toLowerCase().includes(q) ||
          (item.parsed_questions || "").toLowerCase().includes(q)
        );
      });

      const currentHash = JSON.stringify(filtered.map(i => [
        i.id, i.status, i.pinned, (i.images || []).length, Boolean(i.parsed_questions)
      ]));
      if (currentHash === lastRenderHash) return;
      lastRenderHash = currentHash;

      const pinnedItems = filtered.filter(item => item.pinned);
      const pinnedSection = document.getElementById("pinnedSection");
      const pinnedList = document.getElementById("pinnedList");
      if (pinnedItems.length > 0) {
        pinnedSection.style.display = "block";
        pinnedList.innerHTML = pinnedItems.map((item, idx) => cardHtml(item, idx, "pinned")).join("");
        bindCopyEvents(pinnedList, pinnedItems);
      } else {
        pinnedSection.style.display = "none";
        pinnedList.innerHTML = "";
      }

      const container = document.getElementById("list");
      container.innerHTML = filtered.map((item, idx) => cardHtml(item, idx, "all")).join("");
      bindCopyEvents(container, filtered);
    }

    async function clearLogs() {
      await fetch("/api/clear", { method: "POST" });
      allLogs = [];
      lastRenderHash = "";
      render();
    }

    fetchState();
    fetchLogs();
    setInterval(fetchLogs, 1500);
  </script>
</body>
</html>
"""


class ViewerHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        qs = urllib.parse.parse_qs(parsed_url.query)

        if path == "/api/state":
            with STATE_LOCK:
                payload = {"block_watch": BLOCK_WATCH_ENABLED}
            data = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/logs":
            with STATE_LOCK:
                data = json.dumps(LOGS, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/image":
            host = (qs.get("host") or [""])[0]
            src = (qs.get("src") or [""])[0]
            base_name = (qs.get("name") or ["gambar_soal"])[0]
            as_download = (qs.get("download") or ["0"])[0] == "1"

            media = fetch_media_bytes(host, src)
            if not media:
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Gambar belum tersedia di cache proxy. Refresh halaman soal di laptop.")
                return

            safe_base = re.sub(r"[^a-zA-Z0-9._-]", "_", base_name)
            filename = f"{safe_base}{media['ext']}"

            self.send_response(200)
            self.send_header("Content-Type", media["ctype"])
            self.send_header("Content-Length", str(len(media["bytes"])))
            if as_download:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(media["bytes"])
            return

        if path == "/api/download-all-images":
            log_id_str = (qs.get("log_id") or [""])[0]
            with STATE_LOCK:
                entry = FLOW_INDEX.get(int(log_id_str)) if log_id_str.isdigit() else None

            if not entry or not entry.get("images"):
                self.send_response(404)
                self.end_headers()
                return

            buf = io.BytesIO()
            added_count = 0
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for img in entry["images"]:
                    media = fetch_media_bytes(entry["host"], img["src"])
                    if not media:
                        continue
                    safe_base = re.sub(r"[^a-zA-Z0-9._-]", "_", img["base_name"])
                    filename = f"{safe_base}{media['ext']}"
                    zf.writestr(filename, media["bytes"])
                    added_count += 1

            if added_count == 0:
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Belum ada gambar yang berhasil diambil dari cache.")
                return

            zip_bytes = buf.getvalue()
            zip_name = f"exam_images_{entry['time'].replace(':', '')}.zip"
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(len(zip_bytes)))
            self.send_header("Content-Disposition", f'attachment; filename="{zip_name}"')
            self.end_headers()
            self.wfile.write(zip_bytes)
            return

        body = HTML_PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        global BLOCK_WATCH_ENABLED

        if self.path.startswith("/api/watch-mode"):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body_json = json.loads(raw.decode("utf-8"))
            except Exception:
                body_json = {}

            with STATE_LOCK:
                if "block_watch" in body_json:
                    BLOCK_WATCH_ENABLED = bool(body_json["block_watch"])
                current = BLOCK_WATCH_ENABLED

            out = json.dumps({"ok": True, "block_watch": current}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return

        if self.path.startswith("/api/clear"):
            with STATE_LOCK:
                LOGS.clear()
                FLOW_INDEX.clear()
                MEDIA_CACHE.clear()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return


def start_web_server() -> None:
    server = ThreadingHTTPServer((WEB_HOST, WEB_PORT), ViewerHandler)
    ip = get_local_ip()
    print(f"[WEB VIEWER] Buka di HP: http://{ip}:{WEB_PORT}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()


start_web_server()


def request(flow: http.HTTPFlow) -> None:
    remember_request_headers(flow)

    with STATE_LOCK:
        should_block = BLOCK_WATCH_ENABLED and is_watch_request(flow)

    if should_block:
        flow.response = http.Response.make(
            403,
            b"Blocked by local proxy",
            {"Content-Type": "text/plain"}
        )
        add_request_log(flow, blocked=True)
        return

    add_request_log(flow, blocked=False)


def response(flow: http.HTTPFlow) -> None:
    cache_media_if_image(flow)
    update_response_log(flow)