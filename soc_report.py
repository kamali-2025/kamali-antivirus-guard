import html, json, os, platform, socket, webbrowser
from datetime import datetime

def export_soc_reports(console_text: str, scanned_count: int, blocked_count: int, quarantine_dir: str = "quarantine", out_dir: str = "reports") -> dict:
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    human_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    q_files = []
    if os.path.isdir(quarantine_dir):
        for fn in sorted(os.listdir(quarantine_dir)):
            fp = os.path.join(quarantine_dir, fn)
            if os.path.isfile(fp):
                q_files.append({"name": fn, "size_bytes": os.path.getsize(fp)})
    lines = [l for l in console_text.splitlines() if l.strip()]
    alerts = [l for l in lines if "[ALERT" in l or "[THREAT INTEL]" in l or "[MULTI-HOP" in l]
    payload = {
        "product": "Python Antivirus Guard // Cyber-SOC Console v3.0",
        "author": "Dr. Alireza Kamali Dehkordi",
        "generated_at": human_ts,
        "host": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "metrics": {"files_scanned": scanned_count, "threats_blocked": blocked_count, "quarantine_count": len(q_files)},
        "quarantined_items": q_files,
        "highlighted_events": alerts,
        "full_console_log": lines,
    }
    json_path = os.path.abspath(os.path.join(out_dir, f"SOC_Report_{ts}.json"))
    html_path = os.path.abspath(os.path.join(out_dir, f"SOC_Report_{ts}.html"))
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(payload, jf, indent=2)
    q_rows = "".join(f"<tr><td>{html.escape(q['name'])}</td><td>{q['size_bytes']} B</td></tr>" for q in q_files) or "<tr><td colspan=2>No quarantined files</td></tr>"
    log_html = html.escape("\n".join(lines) or "No console events recorded.")
    doc = f"""<!doctype html><html><head><meta charset=utf-8><title>Cyber-SOC Forensic Report {human_ts}</title><style>body{{background:#000;color:#e2e8f0;font-family:Segoe UI,Consolas,monospace;padding:28px}}h1{{color:#38bdf8;margin-bottom:4px}}.sub{{color:#94a3b8;margin-bottom:20px}}.cards{{display:flex;gap:16px;margin-bottom:22px}}.card{{background:#090d16;border:1px solid #1e293b;padding:14px 20px;border-radius:6px;min-width:160px}}.num{{font-size:24px;font-weight:bold;color:#38bdf8}}.warn{{color:#f87171}}table{{width:100%;border-collapse:collapse;margin-bottom:22px}}th,td{{border:1px solid #1e293b;padding:8px 12px;text-align:left}}th{{background:#0f172a;color:#38bdf8}}pre{{background:#05070c;border:1px solid #1e293b;padding:16px;white-space:pre-wrap;color:#7dd3fc;line-height:1.45}}</style></head><body><h1>PYTHON ANTIVIRUS GUARD // CYBER-SOC FORENSIC REPORT</h1><div class=sub>Generated: {human_ts} | Host: {html.escape(payload['host'])} | OS: {html.escape(payload['os'])} | Author: Dr. Alireza Kamali Dehkordi</div><div class=cards><div class=card><div>FILES SCANNED</div><div class=num>{scanned_count}</div></div><div class=card><div>THREATS BLOCKED</div><div class="num warn">{blocked_count}</div></div><div class=card><div>QUARANTINE VAULT</div><div class=num>{len(q_files)}</div></div></div><h2>Quarantined Artifacts</h2><table><tr><th>Quarantined Filename</th><th>Size</th></tr>{q_rows}</table><h2>Full Cyber-SOC Telemetry Log</h2><pre>{log_html}</pre></body></html>"""
    with open(html_path, "w", encoding="utf-8") as hf:
        hf.write(doc)
    webbrowser.open(f"file:///{html_path.replace(os.sep, chr(47))}")
    return {"html": html_path, "json": json_path, "events": len(lines)}
