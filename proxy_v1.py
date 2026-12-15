import json
import socket
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mitmproxy import http

WEB_HOST = "0.0.0.0"
WEB_PORT = 8081
MAX_LOGS = 200
MAX_BODY_CHARS = 100000

LOGS = []
FLOW_INDEX = {}
LOGS_LOCK = threading.Lock()


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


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


def add_request_log(flow: http.HTTPFlow) -> None:
    method = flow.request.method.upper()
    if method not in ("GET", "POST"):
        return

    req_body = flow.request.get_text(strict=False)
    entry = {
        "id": id(flow),
        "time": datetime.now().strftime("%H:%M:%S"),
        "method": method,
        "host": flow.request.pretty_host,
        "url": flow.request.pretty_url,
        "status": "PENDING",
        "payload": format_text_or_json(req_body, dict(flow.request.query) if flow.request.query else None),
        "response": "(menunggu response...)",
    }

    with LOGS_LOCK:
        LOGS.insert(0, entry)
        FLOW_INDEX[id(flow)] = entry
        if len(LOGS) > MAX_LOGS:
            removed = LOGS.pop()
            FLOW_INDEX.pop(removed["id"], None)


def update_response_log(flow: http.HTTPFlow) -> None:
    flow_id = id(flow)
    with LOGS_LOCK:
        entry = FLOW_INDEX.get(flow_id)
        if not entry or not flow.response:
            return

        content_type = flow.response.headers.get("content-type", "").lower()
        if any(t in content_type for t in ("image/", "video/", "audio/", "application/octet-stream", "application/pdf", "font/")):
            size = len(flow.response.content or b"")
            resp_text = f"[Binary response: {content_type or 'unknown'}, {size} bytes]"
        else:
            raw_resp = flow.response.get_text(strict=False)
            resp_text = format_text_or_json(raw_resp)

        entry["status"] = str(flow.response.status_code)
        entry["response"] = resp_text


HTML_PAGE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Proxy GET/POST + Response Viewer</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 12px; background: #111827; color: #f9fafb; }
    .top { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
    input, select, button { padding: 8px 10px; border-radius: 6px; border: 1px solid #374151; background: #1f2937; color: #f9fafb; font-size: 14px; }
    button { cursor: pointer; background: #2563eb; border-color: #2563eb; font-weight: bold; }
    button.secondary { background: #374151; border-color: #4b5563; }
    .card { background: #1f2937; border: 1px solid #374151; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
    .meta { display: flex; justify-content: space-between; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; }
    .badge { padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }
    .GET { background: #065f46; color: #a7f3d0; }
    .POST { background: #92400e; color: #fde68a; }
    .status { font-size: 12px; padding: 2px 7px; border-radius: 4px; background: #374151; color: #e5e7eb; }
    .status-2xx { background: #064e3b; color: #6ee7b7; }
    .status-4xx, .status-5xx { background: #7f1d1d; color: #fca5a5; }
    .url { font-size: 13px; word-break: break-all; color: #93c5fd; margin-bottom: 10px; }
    .sec-head { display: flex; justify-content: space-between; align-items: center; margin: 8px 0 4px 0; font-size: 12px; color: #d1d5db; font-weight: bold; }
    pre { background: #0f172a; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; margin: 0; white-space: pre-wrap; word-break: break-word; max-height: 280px; }
    .copy-btn { padding: 4px 9px; font-size: 12px; background: #059669; border-color: #059669; }
    .copy-resp { background: #7c3aed; border-color: #7c3aed; }
  </style>
</head>
<body>
  <div class="top">
    <select id="methodFilter" onchange="render()">
      <option value="ALL">ALL (GET & POST)</option>
      <option value="POST">POST</option>
      <option value="GET">GET</option>
    </select>
    <input id="searchInput" type="text" placeholder="Filter host / url / payload / response..." oninput="render()" style="flex:1; min-width: 160px;" />
    <button class="secondary" onclick="clearLogs()">Clear</button>
  </div>
  <div id="list"></div>

  <script>
    let allLogs = [];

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
      if (/^2\d\d$/.test(st)) return "status status-2xx";
      if (/^[45]\d\d$/.test(st)) return "status status-4xx";
      return "status";
    }

    function render() {
      const method = document.getElementById("methodFilter").value;
      const q = document.getElementById("searchInput").value.toLowerCase();
      const filtered = allLogs.filter(item => {
        if (method !== "ALL" && item.method !== method) return false;
        if (!q) return true;
        return (
          item.url.toLowerCase().includes(q) ||
          item.host.toLowerCase().includes(q) ||
          item.payload.toLowerCase().includes(q) ||
          item.response.toLowerCase().includes(q)
        );
      });

      const container = document.getElementById("list");
      container.innerHTML = filtered.map((item, idx) => `
        <div class="card">
          <div class="meta">
            <div>
              <span class="badge ${item.method}">${item.method}</span>
              <span class="${statusClass(item.status)}">${escapeHtml(item.status)}</span>
              <span>${escapeHtml(item.time)}</span>
            </div>
          </div>
          <div class="url">${escapeHtml(item.url)}</div>

          <div class="sec-head">
            <span>REQUEST PAYLOAD</span>
            <button class="copy-btn" data-type="payload" data-idx="${idx}">Copy Payload</button>
          </div>
          <pre>${escapeHtml(item.payload)}</pre>

          <div class="sec-head">
            <span>RESPONSE BODY</span>
            <button class="copy-btn copy-resp" data-type="response" data-idx="${idx}">Copy Response</button>
          </div>
          <pre>${escapeHtml(item.response)}</pre>
        </div>
      `).join("");

      container.querySelectorAll(".copy-btn").forEach(btn => {
        const idx = Number(btn.getAttribute("data-idx"));
        const type = btn.getAttribute("data-type");
        btn.addEventListener("click", () => {
          const val = type === "response" ? filtered[idx].response : filtered[idx].payload;
          copyText(val, btn);
        });
      });
    }

    async function clearLogs() {
      await fetch("/api/clear", { method: "POST" });
      allLogs = [];
      render();
    }

    fetchLogs();
    setInterval(fetchLogs, 1500);
  </script>
</body>
</html>
"""


class ViewerHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/logs"):
            with LOGS_LOCK:
                data = json.dumps(LOGS, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        body = HTML_PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path.startswith("/api/clear"):
            with LOGS_LOCK:
                LOGS.clear()
                FLOW_INDEX.clear()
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
    add_request_log(flow)


def response(flow: http.HTTPFlow) -> None:
    update_response_log(flow)