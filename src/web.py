import html
import secrets
import time
import uuid
from collections import deque
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from .config_parser import decode_vpn_uri, parse_awg_config
from .lists import PRESET_SOURCES, ListManager
from .monitor import ServiceMonitor
from .router_engine import RouterEngine

security = HTTPBasic()


def create_app(
    engine: RouterEngine,
    lists: ListManager,
    monitor: ServiceMonitor,
    data_dir: Path,
    web_user: str,
    web_password: str,
    log_buffer: deque[str] | None = None,
) -> FastAPI:
    app = FastAPI(title="AWG Split-Router")
    raw_cfg_path = data_dir / "tunnel_input.txt"

    def require_auth(creds: HTTPBasicCredentials = Depends(security)) -> str:
        ok_user = secrets.compare_digest(creds.username.encode(), web_user.encode())
        ok_pass = secrets.compare_digest(creds.password.encode(), web_password.encode())
        if not (ok_user and ok_pass):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized",
                headers={"WWW-Authenticate": "Basic"},
            )
        return creds.username

    def _fmt_bytes(n: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024:
                return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
            n /= 1024
        return f"{n:.1f} TB"

    def _fmt_handshake(ts: int) -> str:
        if not ts:
            return "нет"
        diff = max(0, int(time.time()) - ts)
        if diff < 60:
            return f"{diff} сек назад"
        if diff < 3600:
            return f"{diff // 60} мин назад"
        return f"{diff // 3600} ч назад"

    @app.get("/", response_class=HTMLResponse)
    async def index(_user: str = Depends(require_auth), msg: str = "", check: str = "") -> str:
        stats = engine.get_awg_stats()
        is_up = stats.get("up", False)
        saved_raw = raw_cfg_path.read_text(encoding="utf-8") if raw_cfg_path.exists() else ""
        decoded_conf = ""
        if saved_raw:
            try:
                decoded_conf = decode_vpn_uri(saved_raw)
            except Exception:
                decoded_conf = saved_raw

        # Toggle switches for built-in presets
        preset_html = ""
        for k, meta in PRESET_SOURCES.items():
            checked = "checked" if lists.enabled_presets.get(k) else ""
            hint = ", ".join(meta.get("static_domains", [])[:3])
            if meta.get("domain_urls") or meta.get("cidr_urls"):
                hint = (hint + " + GitHub") if hint else "GitHub списки"
            preset_html += f"""
            <div class="toggle-row">
              <div>
                <div class="t-title">{html.escape(meta['name'])}</div>
                <div class="t-sub">{html.escape(hint)}</div>
              </div>
              <label class="switch">
                <input type="checkbox" name="presets" value="{k}" {checked}>
                <span class="slider"></span>
              </label>
            </div>"""

        # Toggle switches for user-added custom services
        custom_svc_html = ""
        for svc in lists.custom_services:
            sid = html.escape(svc["id"])
            checked = "checked" if svc.get("enabled") else ""
            entries_preview = ", ".join(svc.get("entries", [])[:4])
            custom_svc_html += f"""
            <div class="toggle-row">
              <div>
                <div class="t-title">{html.escape(svc['name'])}</div>
                <div class="t-sub">{html.escape(entries_preview)}</div>
              </div>
              <div style="display:flex;align-items:center;gap:10px;">
                <label class="switch">
                  <input type="checkbox" name="custom_svc_ids" value="{sid}" {checked}>
                  <span class="slider"></span>
                </label>
                <button type="submit" formaction="/services/delete/{sid}" class="icon-btn" title="Удалить">🗑</button>
              </div>
            </div>"""
        if not custom_svc_html:
            custom_svc_html = '<div class="muted" style="font-size:13px;padding:6px 0;">Пока нет своих сервисов. Добавьте ниже!</div>'

        # Service availability table
        rows_html = ""
        for r in monitor.results:
            badge = '<span class="ok">OK</span>' if r["ok"] else '<span class="err">FAIL</span>'
            route_cls = "vpn" if r["route"] == "VPN" else "direct"
            rows_html += (
                f"<tr>"
                f"<td>{html.escape(r['name'])}</td>"
                f"<td><span class='tag {route_cls}'>{r['route']}</span></td>"
                f"<td>{badge}</td>"
                f"<td>{r['ms']} мс</td>"
                f"<td class='muted'>{html.escape(r['detail'])}</td>"
                f"</tr>"
            )
        if not rows_html:
            rows_html = '<tr><td colspan="5" class="muted">Проверка ещё не выполнялась</td></tr>'

        # Route checker result
        check_html = ""
        if check:
            res = await lists.check_route(check)
            is_vpn = "VPN" in res["route"]
            r_cls = "vpn" if is_vpn else "direct"
            t_esc = html.escape(res["target"])
            check_html = f"""
            <div class="check-res">
              <div><b>{t_esc}</b> → IP: <code>{html.escape(res['detail'])}</code> → <span class="tag {r_cls}">{html.escape(res['route'])}</span></div>
              <div class="btns" style="margin-top:8px;">
                <form method="post" action="/quick-add"><input type="hidden" name="target" value="{t_esc}"><input type="hidden" name="mode" value="vpn"><button type="submit">➕ Добавить в VPN</button></form>
                <form method="post" action="/quick-add"><input type="hidden" name="target" value="{t_esc}"><input type="hidden" name="mode" value="direct"><button type="submit" class="sec">➕ Добавить в Direct</button></form>
              </div>
            </div>"""

        logs_text = "\n".join(list(log_buffer)[-45:]) if log_buffer else "Логи пока пусты"
        banner = f'<div class="banner">{html.escape(msg)}</div>' if msg else ""
        if not is_up:
            status_badge = '<span class="err">ОСТАНОВЛЕН</span>'
        elif monitor.tunnel_ip == "недоступен":
            status_badge = '<span class="err">НЕТ СВЯЗИ (awg0)</span>'
        else:
            status_badge = '<span class="ok">АКТИВЕН (awg0)</span>'

        return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AWG Split-Router</title>
  <style>
    :root {{ --bg:#0b1120; --card:#131c31; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --err:#ef4444; --border:#25324d; }}
    body {{ font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:20px; }}
    .wrap {{ max-width: 1120px; margin: 0 auto; display: grid; gap: 18px; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:14px; padding:18px; }}
    h1 {{ margin:0 0 6px; font-size:22px; }}
    h2 {{ margin:0 0 12px; font-size:16px; color:var(--accent); }}
    .grid2 {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px; }}
    .kv {{ display:flex; justify-content:space-between; padding:7px 0; border-bottom:1px solid #1e293b; font-size:14px; }}
    .ok {{ background:#14532d; color:#86efac; padding:3px 9px; border-radius:6px; font-size:12px; font-weight:600; }}
    .err {{ background:#7f1d1d; color:#fca5a5; padding:3px 9px; border-radius:6px; font-size:12px; font-weight:600; }}
    .tag {{ padding:2px 8px; border-radius:6px; font-size:12px; font-weight:600; }}
    .tag.vpn {{ background:#1e3a8a; color:#93c5fd; }}
    .tag.direct {{ background:#3f3f46; color:#e4e4e7; }}
    .btns {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; }}
    button, .btn-link {{ background:#0284c7; color:#fff; border:none; padding:9px 14px; border-radius:8px; cursor:pointer; font-weight:600; font-size:13px; text-decoration:none; display:inline-block; }}
    button:hover, .btn-link:hover {{ background:#0369a1; }}
    button.danger {{ background:#dc2626; }}
    button.sec, .btn-link.sec {{ background:#334155; }}
    .icon-btn {{ background:transparent; padding:4px 8px; font-size:15px; }}
    .icon-btn:hover {{ background:#334155; }}
    input[type=text], textarea {{ width:100%; box-sizing:border-box; background:#090e1a; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px; font-family:monospace; font-size:12px; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th, td {{ text-align:left; padding:8px; border-bottom:1px solid #1e293b; }}
    .muted {{ color:var(--muted); }}
    .banner {{ background:#0369a1; color:#fff; padding:10px 14px; border-radius:8px; font-size:14px; }}
    .toggle-row {{ display:flex; justify-content:space-between; align-items:center; padding:8px 0; border-bottom:1px solid #1e293b; gap:12px; }}
    .t-title {{ font-size:14px; font-weight:600; }}
    .t-sub {{ font-size:11px; color:var(--muted); }}
    .switch {{ position:relative; display:inline-block; width:44px; height:24px; flex-shrink:0; }}
    .switch input {{ opacity:0; width:0; height:0; }}
    .slider {{ position:absolute; cursor:pointer; inset:0; background:#334155; border-radius:24px; transition:.2s; }}
    .slider:before {{ position:absolute; content:""; height:18px; width:18px; left:3px; bottom:3px; background:#fff; border-radius:50%; transition:.2s; }}
    input:checked + .slider {{ background:#22c55e; }}
    input:checked + .slider:before {{ transform:translateX(20px); }}
    .tabs {{ display:flex; gap:8px; margin-bottom:10px; }}
    .tab-btn {{ background:#1e293b; padding:6px 12px; font-size:12px; }}
    .tab-btn.active {{ background:#0284c7; }}
    .check-res {{ margin-top:12px; padding:12px; background:#090e1a; border:1px solid var(--border); border-radius:8px; font-size:13px; }}
    pre {{ background:#090e1a; border:1px solid var(--border); border-radius:8px; padding:12px; font-size:11px; overflow:auto; max-height:260px; margin:0; }}
  </style>
</head>
<body>
<div class="wrap">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
    <div>
      <h1>🛡 AWG Split-Router (AmneziaWG 2.0)</h1>
      <div class="muted" style="font-size:13px;">Умная маршрутизация сервера, Docker и AWG-туннеля друзей</div>
    </div>
    <div>{status_badge}</div>
  </div>
  {banner}

  <div class="grid2">
    <div class="card">
      <h2>Состояние туннеля</h2>
      <div class="kv"><span>Endpoint</span><span>{html.escape(stats.get("endpoint") or "—")}</span></div>
      <div class="kv"><span>Handshake</span><span>{_fmt_handshake(stats.get("handshake_ts", 0))}</span></div>
      <div class="kv"><span>Трафик RX / TX</span><span>{_fmt_bytes(stats.get("rx_bytes", 0))} / {_fmt_bytes(stats.get("tx_bytes", 0))}</span></div>
      <div class="kv"><span>Прямой IP (ens18)</span><span>{html.escape(monitor.direct_ip)}</span></div>
      <div class="kv"><span>IP через туннель (awg0)</span><span>{html.escape(monitor.tunnel_ip)}</span></div>
      <div class="btns">
        <form method="post" action="/tunnel/start"><button type="submit">▶️ Старт / Рестарт</button></form>
        <form method="post" action="/tunnel/stop"><button type="submit" class="danger">⏹ Стоп</button></form>
        <form method="post" action="/test/alert"><button type="submit" class="sec">📲 Тест Telegram</button></form>
      </div>
    </div>

    <div class="card">
      <h2>Редактор конфига подключения</h2>
      <div class="tabs">
        <button type="button" class="tab-btn active" onclick="showTab('conf')">📝 Редактор .conf (INI)</button>
        <button type="button" class="tab-btn" onclick="showTab('uri')">🔗 Импорт vpn://</button>
      </div>
      <form id="tab-conf" method="post" action="/config">
        <textarea name="raw_config" rows="8">{html.escape(decoded_conf)}</textarea>
        <div class="btns"><button type="submit">💾 Сохранить .conf и применить</button></div>
      </form>
      <form id="tab-uri" method="post" action="/config" style="display:none;">
        <textarea name="raw_config" rows="8" placeholder="Вставьте ссылку vpn://...">{html.escape(saved_raw if saved_raw.startswith('vpn://') else '')}</textarea>
        <div class="btns"><button type="submit">💾 Импортировать vpn:// и применить</button></div>
      </form>
    </div>
  </div>

  <div class="card">
    <h2>Тумблеры сервисов (через туннель awg0)</h2>
    <div class="muted" style="font-size:12px;margin-bottom:10px;">
      Обновлено: {html.escape(lists.last_refresh or '—')} |
      VPN CIDRs: {lists.last_stats.get('vpn_cidrs', 0)} |
      Direct CIDRs: {lists.last_stats.get('direct_cidrs', 0)} |
      Резолвлено доменов: {lists.last_stats.get('domains_resolved', 0)}
    </div>
    <form method="post" action="/lists">
      <div class="grid2">
        <div>
          <b>Встроенные категории:</b>
          {preset_html}
        </div>
        <div>
          <b>Ваши сервисы:</b>
          {custom_svc_html}
          <b style="display:block;margin-top:14px;">Дополнительные домены/IP в VPN (построчно):</b>
          <textarea name="custom_vpn" rows="4" placeholder="example.com&#10;1.2.3.0/24">{html.escape(chr(10).join(lists.custom_vpn_entries))}</textarea>
          <b style="display:block;margin-top:10px;">Всегда напрямую — Direct (РФ / MAX):</b>
          <textarea name="custom_direct" rows="4">{html.escape(chr(10).join(lists.custom_direct_entries))}</textarea>
        </div>
      </div>
      <div class="btns">
        <button type="submit">🔄 Сохранить тумблеры и обновить списки</button>
      </div>
    </form>

    <hr style="border:0;border-top:1px solid var(--border);margin:18px 0;">
    <b>➕ Добавить свой сервис с тумблером:</b>
    <form method="post" action="/services/add" class="grid2" style="margin-top:8px;align-items:end;">
      <div>
        <div class="t-sub" style="margin-bottom:4px;">Название сервиса</div>
        <input type="text" name="name" placeholder="Например: Netflix или Rutracker" required>
      </div>
      <div>
        <div class="t-sub" style="margin-bottom:4px;">Домены или IP/подсети (через запятую или пробел)</div>
        <input type="text" name="entries" placeholder="netflix.com, nflxvideo.net" required>
      </div>
      <div><button type="submit">➕ Добавить сервис</button></div>
    </form>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>Проверка маршрута (DNS + nftables)</h2>
      <form method="get" action="/" style="display:flex;gap:8px;">
        <input type="text" name="check" value="{html.escape(check)}" placeholder="Введите домен или IP, напр. youtube.com">
        <button type="submit" style="flex-shrink:0;">🔍 Проверить</button>
      </form>
      {check_html}
    </div>

    <div class="card">
      <h2>Резервная копия настроек</h2>
      <div class="muted" style="font-size:13px;margin-bottom:10px;">Экспорт/импорт всех тумблеров и ваших списков в JSON.</div>
      <div class="btns">
        <a href="/export" class="btn-link sec">⬇️ Скачать JSON</a>
      </div>
      <form method="post" action="/import" style="margin-top:10px;">
        <textarea name="raw_json" rows="3" placeholder="Вставьте JSON для восстановления..."></textarea>
        <div class="btns"><button type="submit" class="sec">⬆️ Импортировать JSON</button></div>
      </form>
    </div>
  </div>

  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <h2>Доступность сервисов <span class="muted" style="font-size:12px;">(проверка: {html.escape(monitor.last_check or '—')})</span></h2>
      <form method="post" action="/monitor/run"><button type="submit">🔍 Проверить сейчас</button></form>
    </div>
    <table>
      <thead><tr><th>Сервис</th><th>Маршрут</th><th>Статус</th><th>Пинг</th><th>Детали</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Живые логи (awg-router)</h2>
    <pre>{html.escape(logs_text)}</pre>
  </div>
</div>
<script>
function showTab(t) {{
  document.getElementById('tab-conf').style.display = t === 'conf' ? 'block' : 'none';
  document.getElementById('tab-uri').style.display = t === 'uri' ? 'block' : 'none';
  var btns = document.querySelectorAll('.tab-btn');
  btns[0].classList.toggle('active', t === 'conf');
  btns[1].classList.toggle('active', t === 'uri');
}}
</script>
</body>
</html>"""

    async def _reapply_lists() -> None:
        direct_cidrs, vpn_cidrs = await lists.build_sets()
        if engine.is_running:
            engine.apply_sets(direct_cidrs, vpn_cidrs)
        await monitor.run_checks()

    @app.post("/tunnel/start")
    async def tunnel_start(_user: str = Depends(require_auth)):
        if not raw_cfg_path.exists():
            return RedirectResponse("/?msg=Сначала+сохраните+конфиг+AmneziaVPN", status_code=303)
        try:
            parsed = parse_awg_config(raw_cfg_path.read_text(encoding="utf-8"))
            await engine.start(parsed)
            await _reapply_lists()
            return RedirectResponse("/?msg=Туннель+запущен+и+правила+применены", status_code=303)
        except Exception as exc:
            return RedirectResponse(f"/?msg=Ошибка:+{str(exc)[:120]}", status_code=303)

    @app.post("/tunnel/stop")
    async def tunnel_stop(_user: str = Depends(require_auth)):
        await engine.stop()
        await monitor.run_checks()
        return RedirectResponse("/?msg=Туннель+остановлен", status_code=303)

    @app.post("/config")
    async def save_config(raw_config: str = Form(...), _user: str = Depends(require_auth)):
        try:
            parsed = parse_awg_config(raw_config)
            raw_cfg_path.write_text(raw_config.strip(), encoding="utf-8")
            await engine.start(parsed)
            await _reapply_lists()
            return RedirectResponse("/?msg=Конфиг+сохранён+и+туннель+перезапущен", status_code=303)
        except Exception as exc:
            return RedirectResponse(f"/?msg=Ошибка+конфига:+{str(exc)[:120]}", status_code=303)

    @app.post("/lists")
    async def save_lists(request: Request, _user: str = Depends(require_auth)):
        form = await request.form()
        selected_presets = set(form.getlist("presets"))
        for k in lists.enabled_presets:
            lists.enabled_presets[k] = k in selected_presets

        selected_custom = set(form.getlist("custom_svc_ids"))
        for svc in lists.custom_services:
            svc["enabled"] = svc["id"] in selected_custom

        lists.custom_vpn_entries = [ln.strip() for ln in str(form.get("custom_vpn", "")).splitlines() if ln.strip()]
        lists.custom_direct_entries = [ln.strip() for ln in str(form.get("custom_direct", "")).splitlines() if ln.strip()]
        lists.save_state()

        await _reapply_lists()
        return RedirectResponse("/?msg=Тумблеры+и+списки+обновлены", status_code=303)

    @app.post("/services/add")
    async def add_service(name: str = Form(...), entries: str = Form(...), _user: str = Depends(require_auth)):
        parsed_entries = [x.strip() for x in entries.replace(",", "\n").split() if x.strip()]
        if parsed_entries:
            lists.custom_services.append(
                {
                    "id": uuid.uuid4().hex[:8],
                    "name": name.strip(),
                    "enabled": True,
                    "entries": parsed_entries,
                }
            )
            lists.save_state()
            await _reapply_lists()
        return RedirectResponse("/?msg=Сервис+добавлен+и+включён", status_code=303)

    @app.post("/services/delete/{svc_id}")
    async def delete_service(svc_id: str, _user: str = Depends(require_auth)):
        lists.custom_services = [s for s in lists.custom_services if s.get("id") != svc_id]
        lists.save_state()
        await _reapply_lists()
        return RedirectResponse("/?msg=Сервис+удалён", status_code=303)

    @app.post("/quick-add")
    async def quick_add(target: str = Form(...), mode: str = Form(...), _user: str = Depends(require_auth)):
        t = target.strip()
        if t:
            if mode == "vpn" and t not in lists.custom_vpn_entries:
                lists.custom_vpn_entries.append(t)
            elif mode == "direct" and t not in lists.custom_direct_entries:
                lists.custom_direct_entries.append(t)
            lists.save_state()
            await _reapply_lists()
        return RedirectResponse(f"/?check={t}&msg=Добавлено+в+{mode.upper()}", status_code=303)

    @app.get("/export", response_class=PlainTextResponse)
    async def export_settings(_user: str = Depends(require_auth)):
        return PlainTextResponse(
            lists.export_json(),
            headers={"Content-Disposition": "attachment; filename=awg-router-lists.json"},
        )

    @app.post("/import")
    async def import_settings(raw_json: str = Form(...), _user: str = Depends(require_auth)):
        try:
            lists.import_json(raw_json)
            await _reapply_lists()
            return RedirectResponse("/?msg=Настройки+импортированы", status_code=303)
        except Exception as exc:
            return RedirectResponse(f"/?msg=Ошибка+импорта:+{str(exc)[:100]}", status_code=303)

    @app.post("/monitor/run")
    async def run_monitor(_user: str = Depends(require_auth)):
        await monitor.run_checks()
        return RedirectResponse("/?msg=Проверка+доступности+завершена", status_code=303)

    @app.post("/test/alert")
    async def test_alert(_user: str = Depends(require_auth)):
        ok = await monitor.send_tg_alert(
            f"🔔 <b>AWG-Router:</b> тестовое уведомление.\n"
            f"Прямой IP: <code>{html.escape(monitor.direct_ip)}</code>\n"
            f"IP туннеля: <code>{html.escape(monitor.tunnel_ip)}</code>"
        )
        msg = "Тестовое+уведомление+отправлено" if ok else "Не+удалось+отправить+в+Telegram"
        return RedirectResponse(f"/?msg={msg}", status_code=303)

    return app
