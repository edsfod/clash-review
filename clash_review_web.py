#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
clash_review_web —— clash_review 的本地网页界面（仅标准库）

启动一个只监听 127.0.0.1 的 HTTP 服务，提供 web/ 下的单页面与 /api/*，并打开浏览器。
三页：待审（漏网归类）/ 地域放行（可疑排序与全表）/ 规则管理（六个自定义规则集与体检；名字取自 Clash 配置）。
所有读写都调用 clash_review.py 里的同一套函数，命令行与网页行为一致。

安全：只绑定 127.0.0.1；校验 Host 头（防 DNS 重绑定）；写操作要求自定义头 X-Clash-Review
（跨站页面带不了这个头而不触发预检，本服务不应答预检），并校验 Origin。

服务外壳（后台运行的日志与失败对话框、单实例、--stop、空闲退出、安全校验、/api/display、/api/prefs、
配色与显示设置 /kit/*）来自本目录的 web-kit/（随工具带的副本，见本工具 README）。本文件只写业务接口。

用法：pythonw clash_review_web.py [--port 8765] [--no-browser] [--config-dir PATH] [--stop]
已有实例在同一端口运行时，只打开浏览器后退出。--stop 停止正在运行的实例。

在后台运行、不开控制台窗口（ui-style 第 3 节「后台运行」）：review-gui.bat 用 pythonw 启动后立即返回。
没有控制台时，输出写到 var/web.log；启动失败（端口被占、找不到配置目录）弹系统对话框告知。
没人用时自己退出，不一直占着端口：打开的页面每分钟报一次到，连续 IDLE_MINUTES 分钟没有任何请求、且没有后台任务在跑，就退出。
"""
import os, sys, json, argparse, webbrowser

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "web-kit"))      # 随本工具带的副本（来历见 vendor.json）
import clash_review as cr
import webkit

WEB = os.path.join(HERE, "web")
SIGNATURE = "clash-review-web"


IDLE_MINUTES = 30


ApiError = webkit.ApiError


# ---------------- 数据组装 ----------------
_ip2asn = {"loaded": False, "table": None}

def ip_table():
    if not _ip2asn["loaded"]:
        _ip2asn["table"] = cr.load_ip2asn(); _ip2asn["loaded"] = True
    return _ip2asn["table"]

def _rec(host, r, kind):
    d = {"host": host, "kind": kind, "count": r["count"], "first": r["first"], "last": r["last"],
         "ports": sorted(r["ports"], key=lambda p: (len(p), p)), "procs": sorted(r.get("procs") or []),
         "ctx": list(r.get("ctx") or [])}
    if kind == "ip":
        d["info"] = cr.enrich_ip(host, ip_table())
    return d

def _written_to(ctx, kind, cat):
    """提示里写进了哪个规则集：规则服务的规则集 id，或本机收件箱的名字。"""
    return ((ctx.dest.rulesets.get(kind) or {}).get(cat) or "?") if ctx.dest else ctx.names[kind][cat]

def api_status(ctx, q):
    d = cr.status_data(ctx)
    d["log"] = cr.scanlog_tail(ctx, 3)
    d["model"] = _model_brief()
    return d

# ---------------- 模型选择（advisor「各家接口」；存 settings.json 的 model）----------------
def _model_brief():
    """顶栏用：当前模型名与能不能用（只看本机能看到的：Codex 登没登录、密钥文件在不在），不联网。"""
    import advisor
    try:
        c = advisor.model_conf(); name = advisor.model_name(c); problem = ""
        if c["provider"] == "codex" and not advisor.codex_logged_in(): problem = "Codex 还没登录"
        elif c["provider"] == "openai" and c.get("key_file") and not os.path.exists(c["key_file"]): problem = "找不到密钥文件"
        return {"name": name, "provider": c["provider"], "model": c.get("model") or "", "problem": problem}
    except Exception as e:
        return {"name": "?", "provider": "", "model": "", "problem": f"{type(e).__name__}: {e}"}

def api_model(ctx, q):
    import advisor
    c = advisor.model_conf()
    try: exe = advisor.codex_exe(); exe_err = ""
    except RuntimeError as e: exe, exe_err = "", str(e)
    return {"conf": {k: v for k, v in c.items() if k in ("provider", "model", "effort", "base_url", "key_file", "key_env")},
            "name": advisor.model_name(c), "default": advisor.DEFAULT_MODEL,
            "codex": {"logged_in": advisor.codex_logged_in(), "exe": exe, "error": exe_err, "models": advisor.codex_models(),
                      "home": advisor.CODEX_HOME, "login_running": bool(_LOGIN.get("proc") and _LOGIN["proc"].poll() is None)},
            "claude": {"models": ["haiku", "sonnet"]}}

def api_model_set(ctx, body):
    """body：{provider, model, effort?, base_url?, key_file?}。只存设置，不试调（试调要花额度，由「理由」按钮来试）。"""
    import advisor
    p = body.get("provider")
    s = lambda k: str(body.get(k) or "").strip()
    if p == "codex":
        conf = {"provider": "codex", "model": s("model") or advisor.DEFAULT_MODEL["model"],
                "effort": s("effort") if s("effort") in ("low", "medium", "high") else "low"}
    elif p == "claude":
        if s("model") not in ("haiku", "sonnet"): raise ApiError("Claude 模型只能选 haiku 或 sonnet")
        conf = {"provider": "claude", "model": s("model")}
    elif p == "none":
        conf = {"provider": "none"}
    elif p == "openai":
        if not s("base_url").startswith(("https://", "http://")): raise ApiError("接口地址要以 https:// 开头")
        if not s("model"): raise ApiError("缺模型名")
        if not s("key_file"): raise ApiError("缺密钥文件路径（只填文件路径，不在网页里填密钥本身）")
        if not os.path.isfile(s("key_file")): raise ApiError(f"找不到密钥文件：{s('key_file')}")
        conf = {"provider": "openai", "base_url": s("base_url"), "model": s("model"), "key_file": s("key_file")}
    else: raise ApiError("未知的模型来源")
    cr.save_setting("model", conf)
    return {"name": advisor.model_name(conf)}

_LOGIN = {}
def api_model_login(ctx, body):
    """在后台运行 codex login（给本工具单独的 Codex 数据目录），它会打开浏览器；页面轮询 /api/model 看登录好了没有。"""
    import advisor, subprocess
    if _LOGIN.get("proc") and _LOGIN["proc"].poll() is None: return {"running": True}
    os.makedirs(advisor.CODEX_HOME, exist_ok=True)
    _LOGIN["proc"] = subprocess.Popen([advisor.codex_exe(), "login"], env=dict(os.environ, CODEX_HOME=advisor.CODEX_HOME),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return {"running": True}

def api_pending(ctx, q):
    pending = cr.load_pending(ctx.pending)
    groups = []
    for g in cr.context_groups(pending):
        items = [_rec(h, pending["domains"][h], "domain") if h in pending["domains"]
                 else _rec(h, pending["ips"][h], "ip") for h in g]
        groups.append({"items": items, "last": max(i["last"] for i in items)})
    groups.sort(key=lambda g: g["last"], reverse=True)
    ignored = [{"host": h, "time": v.get("time") or "", "count": (v.get("rec") or {}).get("count") or 0,
                "procs": (v.get("rec") or {}).get("procs") or []} for h, v in cr.list_ignored(ctx)]
    return {"groups": groups, "domains": len(pending["domains"]), "ips": len(pending["ips"]), "ignored": ignored}

def api_unignore(ctx, body):
    hosts = [h for h in body.get("hosts", []) if isinstance(h, str)]
    if not hosts: raise ApiError("没有选择任何条目")
    back = cr.unignore_pending(ctx, hosts)
    return {"notes": [{"k": "放回", "cat": "", "t": f"{h}（回到待审，可重新归类）"} for h in back]}

def api_blocked(ctx, q):
    """最近被拒的连接（watch 记的），新的在前；watching 为 False 时记录不会再更新。"""
    return {"rows": cr.blocked_rows(ctx), "watching": cr._watch_running(ctx)}

def api_blocked_allow(ctx, body):
    """“拦截”页的放行：归为代理或直连。名单拦下的靠这个解除，写法与待审里归类相同。"""
    host = body.get("host"); cat = body.get("cat")
    if cat not in ("proxy", "direct"): raise ApiError("只能放行为代理或直连")
    if not isinstance(host, str) or not (cr.is_domain(host) or cr.is_ip(host)): raise ApiError("不是域名或 IP")
    out, _ = cr.promote(ctx, {cat: [host]})
    notes = []
    for c, kind, added, ns in out:
        name = _written_to(ctx, kind, c)
        notes += [{"k": "写入", "cat": c, "t": f"{name}  {e}"} for e in added]
        notes += [{"k": "提示", "cat": "", "t": n} for n in ns]
    if not any(added for _, _, added, _ in out):
        notes.append({"k": "提示", "cat": "", "t": f"{host} 已经在规则里，没有新增"})
    return {"notes": notes}

# 人工裁定日志：应用前先取快照（应用后条目就从清单里移除了），连同模型当时的推荐一起记下（见 clash_review「人工裁定日志」）
def _advice_brief(adv, kind, host):
    a = adv.get(f"{kind}:{host}")
    if not a: return None
    m = a.get("model") or {}
    return {"recommend": a.get("recommend"), "split": a.get("split"), "model_decision": m.get("decision"), "votes": m.get("votes"),
            "list_verdict": a.get("list_verdict"), "prompt_hash": a.get("prompt_hash"), "model_name": a.get("model_name"), "checked": a.get("checked"),
            "model_error": a.get("model_error") or None}

def _decision(kind, host, decision, snap, adv, body=None):
    """body：应用请求。其中 ai 是从网页 AI 导入的结论（{主机: 结论}），一并记下，评估时能分出照着网页 AI 选的。"""
    import datetime
    d = {"time": datetime.datetime.now().isoformat(timespec="seconds"), "kind": kind, "host": host, "decision": decision,
         "snapshot": snap, "advice": _advice_brief(adv, kind, host)}
    ai = (body or {}).get("ai")
    if isinstance(ai, dict) and isinstance(ai.get(host), str): d["web_ai"] = ai[host]
    return d

def api_pending_apply(ctx, body):
    targets = {c: [h for h in body.get(c, []) if isinstance(h, str)] for c in cr.CAT_ORDER}
    ignore = [h for h in body.get("ignore", []) if isinstance(h, str)]
    if not any(targets.values()) and not ignore: raise ApiError("没有选择任何条目")
    p = cr.load_pending(ctx.pending); adv = _advice_load(ctx); log = []
    for dec, hosts in list(targets.items()) + [("ignore", ignore)]:
        for h in hosts:
            r = p["domains"].get(h) or p["ips"].get(h) or {}
            snap = {"count": r.get("count"), "procs": sorted(r.get("procs") or []), "ctx": list(r.get("ctx") or []), "ports": sorted(r.get("ports") or [])}
            log.append(_decision("pending", h, dec, snap, adv, body))
    out, moved = cr.promote(ctx, targets) if any(targets.values()) else ([], [])
    notes = []
    if ignore:
        gone = cr.ignore_pending(ctx, ignore)
        notes += [{"k": "忽略", "cat": "", "t": f"{h}（移出待审，未写规则；再出现会回来，也可在本页底部「已忽略」放回）"} for h in gone]
    for cat, kind, added, ns in out:
        name = _written_to(ctx, kind, cat)
        notes += [{"k": "写入", "cat": cat, "t": f"{name}  {e}"} for e in added]
        notes += [{"k": "提示", "cat": "", "t": n} for n in ns]
    cr.append_decisions(ctx, log)
    return {"notes": notes, "removed": moved}

def api_suggest(ctx, q):
    rows = cr.suggest_routed(ctx)
    return {"rows": [{"host": h, "bucket": b, "score": round(sc, 1), "why": why, "count": rec["count"]}
                     for h, b, sc, why, rec in rows],
            "reviewed": len(cr.load_reviewed(ctx)), "min": cr.SUGGEST_MIN}

def api_routed(ctx, q):
    routed = cr.load_routed(ctx.routed)
    bucket = q.get("bucket", "all"); flt = q.get("q", "").strip().lower()
    try: limit = max(1, min(2000, int(q.get("limit", "200"))))
    except ValueError: limit = 200
    rows = []
    for b in ("direct", "proxy"):
        if bucket not in ("all", b): continue
        for h, r in routed[b].items():
            if flt and flt not in h.lower(): continue
            rows.append({"host": h, "bucket": b, "count": r["count"], "last": r["last"],
                         "ports": sorted(r["ports"], key=lambda p: (len(p), p))})
    rows.sort(key=lambda x: -x["count"])
    return {"rows": rows[:limit], "matched": len(rows),
            "totals": {"all": len(routed["direct"]) + len(routed["proxy"]),
                       "direct": len(routed["direct"]), "proxy": len(routed["proxy"])}}

def api_routed_apply(ctx, body):
    pick = lambda k: [h for h in body.get(k, []) if isinstance(h, str) and h.strip()]
    rej, ok, dr, keep = pick("reject"), pick("ok"), pick("direct"), pick("keep")
    if not (rej or ok or dr or keep): raise ApiError("没有标记任何条目")
    views = body.get("views") if isinstance(body.get("views"), dict) else {}      # 每项是在哪个视图里标的
    kind_of = {"sus": "suspicious", "dir": "todirect"}
    routed = cr.load_routed(ctx.routed); adv = _advice_load(ctx); log = []
    for dec, hosts in (("reject", rej), ("ok", ok), ("direct", dr), ("keep", keep)):
        for h in hosts:
            kind = kind_of.get(views.get(h), "routed")
            b = "proxy" if h in routed["proxy"] else "direct" if h in routed["direct"] else None
            r = routed[b][h] if b else {}
            snap = {"bucket": b, "count": r.get("count"), "sites": list(r.get("sites") or []), "ports": sorted(r.get("ports") or [])}
            log.append(_decision(kind, h, "proxy" if dec == "keep" else dec, snap, adv, body))
    notes = []
    if dr or rej:
        added, ns = cr.routed_classify(ctx, {c: hs for c, hs in (("direct", dr), ("reject", rej)) if hs})
        for c in ("direct", "reject"):
            notes += [{"k": "写入", "cat": c, "t": _written_to(ctx, "ip" if cr.is_ip_token(e) else "domain", c) + "  " + e} for e in added.get(c, [])]
        notes += [{"k": "提示", "cat": "", "t": n} for n in ns]
    if keep:
        cr.save_keepproxy(ctx, cr.load_keepproxy(ctx) | set(keep))
        notes.append({"k": "看过", "cat": "", "t": f"{len(keep)} 项保持代理，不再出现在「可改直连」里"})
    if ok:
        cr.save_reviewed(ctx, cr.load_reviewed(ctx) | set(ok))
        notes.append({"k": "看过", "cat": "", "t": f"{len(ok)} 项标为正常，不再出现在可疑排序里"})
    cr.append_decisions(ctx, log)
    return {"notes": notes}

def _set_of(ctx, name):
    for kind in ("domain", "ip"):
        for cat, n in ctx.names[kind].items():
            if name == n: return kind, cat
    raise ApiError(f"未知规则集 {name}")

def _policy_flags(sets):
    """直连规则集里按现在的策略该保持代理的条目（cr.direct_exclusion，离线）：{条目: 原因}。
    策略改了，以前写进直连的不会自己改回来（2026-10-01 发现 9-26 按旧提示词直连的 GitHub、证书状态服务还在），规则页标出来。
    国内的域名（v2fly geolocation-cn）不标：登录类的国内站本来就该直连。"""
    import external
    for s in sets:
        if s.get("cat") != "direct" or s.get("kind") != "domain": continue
        flags = {}
        for e in s["entries"]:
            h = cr._dom_base(e); lk = external.lookup(h)
            if lk and "geolocation-cn" in lk["categories"]: continue
            why = cr.direct_exclusion(h, lk)
            if why: flags[e] = why
        s["flags"] = flags
    return sets

def api_rules(ctx, q):
    if ctx.dest:     # 规则在规则服务上：列出服务端能写的全部规则集，经写入接口直接改（见 docs/destinations.md）
        return {"sets": _policy_flags(cr.dest_editor(ctx)), "dest": {"endpoint": ctx.dest.endpoint, "admin_url": ctx.dest.admin_url},
                "default": (ctx.dest.rulesets.get("domain") or {}).get("proxy")}     # 默认选中新条目写进去的代理规则集
    sets = []
    for kind in ("domain", "ip"):
        for cat in cr.CAT_ORDER:
            sets.append({"name": ctx.names[kind][cat], "kind": kind, "cat": cat,
                         "entries": cr.load_ruleset(ctx, kind, cat)})
    return {"sets": _policy_flags(sets)}

def api_rules_add(ctx, body):
    v = str(body.get("value", "")).strip()
    if not v: raise ApiError("条目为空")
    if ctx.dest:
        added, notes = cr.dest_edit(ctx, "add", body.get("set", ""), v, exact=bool(body.get("exact")))
        return {"added": added, "notes": notes}
    kind, cat = _set_of(ctx, body.get("set", ""))
    if kind == "ip" and not cr.is_ip_token(v): raise ApiError(f"{v} 不是 IP 或 CIDR")
    if kind == "domain" and (cr.is_ip_token(v) or not cr.is_domain(cr._dom_base(v))): raise ApiError(f"{v} 不是域名")
    notes = []; added = cr.move_entry(ctx, kind, None, cat, v, notes)
    return {"added": added, "notes": notes}

def api_rules_delete(ctx, body):
    if ctx.dest:
        entry = str(body.get("entry", "")); _, notes = cr.dest_edit(ctx, "delete", body.get("set", ""), entry)
        return {"removed": [entry], "notes": notes}
    kind, cat = _set_of(ctx, body.get("set", ""))
    removed = cr.remove_from(ctx, kind, cat, [str(body.get("entry", ""))])
    if not removed: raise ApiError("条目不存在（可能已被改动，刷新后再试）")
    return {"removed": removed}

def api_rules_move(ctx, body):
    if ctx.dest:     # to 是目标规则集（网页从 moves / layers 里取）
        added, notes = cr.dest_edit(ctx, "move", body.get("set", ""), str(body.get("entry", "")), body.get("to", ""))
        return {"added": added, "notes": notes}
    kind, cat = _set_of(ctx, body.get("set", "")); dst = body.get("to", "")
    if dst not in cr.CAT_ORDER or dst == cat: raise ApiError("目标分类无效")
    entry = str(body.get("entry", ""))
    if entry not in cr.load_ruleset(ctx, kind, cat): raise ApiError("条目不存在（可能已被改动，刷新后再试）")
    notes = []; added = cr.move_entry(ctx, kind, cat, dst, entry, notes)
    return {"added": added, "notes": notes}

def api_tidy(ctx, q):
    if ctx.dest:     # 体检只管本机收件箱；规则服务的冗余与重叠由服务端在写入时提示
        return {"redundant": [], "placeholder": [], "reserved": [], "overlap": [], "merge": []}
    rep = cr.ruleset_audit(ctx)
    return {"redundant": [{"kind": k, "cat": c, "entry": p, "by": by} for k, c, p, by in rep["redundant"]],
            "placeholder": [{"kind": k, "cat": c} for k, c in rep["placeholder"]],
            "reserved": [{"cat": c, "entry": p} for c, p in rep["reserved"]],
            "overlap": rep["overlap"],
            "merge": [{"cat": c, "parent": par, "hosts": hs} for c, par, hs in rep["merge"]]}

def api_tidy_apply(ctx, body):
    return {"notes": cr.tidy_apply(ctx)}

def api_tidy_merge(ctx, body):
    """合并候选：把父域写入该类，add_domains 会移除本类中被它覆盖的子域。只接受体检当前列出的候选。"""
    cat = body.get("cat", ""); parent = str(body.get("parent", "")).strip().lower()
    if not any(c == cat and par == parent for c, par, _ in cr.ruleset_audit(ctx)["merge"]):
        raise ApiError("不是当前的合并候选（刷新后再试）")
    notes = []; added = cr.add_domains(ctx, cat, [parent], notes)
    return {"added": added, "notes": notes}

# ---------------- 推荐与理由（三层并排，只作提示，从不自动选择；见 layers.py）----------------
# 名单（第 3 层离线部分）很快，列表一加载就查；模型要几十秒，在后台线程里跑，页面轮询进度。
# 结果缓存到 var/advice.json（按 类型:主机），再打开页面直接显示上次的结论与查询时间。
import threading, uuid
_ADV_LOCK = threading.Lock()
_JOBS = {}

def _advice_path(ctx): return os.path.join(ctx.review, "advice.json")

def _advice_load(ctx):
    try:
        with open(_advice_path(ctx), encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return {}

def api_lists(ctx, q):
    import external
    hosts = [h for h in q.get("hosts", "").split(",") if h][:500]
    out = {}
    for h in hosts:
        if cr.is_ip(h): continue
        lk = external.lookup(h)
        if lk is None: return {"missing": True, "hosts": {}}
        out[h] = {"verdict": external.verdict(lk), "block": sorted({n.split("（")[0] for n, _ in lk["block"]}),
                  "owner": lk["owner"][:3]}
    return {"missing": False, "hosts": out}

def _stale(a, ph):
    """推荐理由是否过期（规则见 advisor「缓存规则」）：看提示词改没改过、模型换没换过，不按时间过期。
    ph：advisor.advice_version() 的 (提示词指纹, 模型名)。返回原因或空字符串。不用模型时以前的推荐照常参考。"""
    if a.get("prompt_hash") != ph[0]: return "提示词改过"
    if ph[1] == "none": return ""
    return "" if (a.get("model_name") or advisor_old_model()) == ph[1] else "换了模型"

def advisor_old_model(): return "openai:deepseek-flash"      # 1.4.0 之前的推荐没记模型名，都是 DeepSeek 给的

def api_advice(ctx, q):
    import advisor
    kind = q.get("kind", "pending"); hosts = [h for h in q.get("hosts", "").split(",") if h]
    adv = _advice_load(ctx); ph = advisor.advice_version()
    return {"advice": {h: dict(adv[f"{kind}:{h}"], stale=_stale(adv[f"{kind}:{h}"], ph)) for h in hosts if f"{kind}:{h}" in adv}}

def _advice_save(ctx, kind, host, r):
    with _ADV_LOCK:
        adv = _advice_load(ctx); adv[f"{kind}:{host}"] = r
        cr._atomic_write_text(_advice_path(ctx), json.dumps(adv, ensure_ascii=False))

def _pending_item(ctx, host):
    p = cr.load_pending(ctx.pending)
    r = p["domains"].get(host) or p["ips"].get(host)
    if not r: return None
    return {"kind": "pending", "host": host, "count": r["count"], "procs": sorted(r.get("procs") or []), "ctx": list(r.get("ctx") or [])}

def _suspicious_item(ctx, host):
    for h, b, sc, why, rec in cr.suggest_routed(ctx, include_reviewed=True):
        if h == host:
            return {"kind": "suspicious", "host": h, "bucket": b, "count": rec["count"], "reasons": why, "sites": list(rec.get("sites") or [])}
    return None

def _todirect_item(ctx, host):
    rec = cr.load_routed(ctx.routed)["proxy"].get(host)
    return {"kind": "todirect", "host": host, "count": rec["count"]} if rec else None

def api_advice_run(ctx, body):
    """body：{kind: pending|suspicious|todirect, hosts: [...]}。一项时算「单行理由」，把前后连接发给模型；多项时不发。"""
    import layers, advisor
    kind = body.get("kind"); hosts = [h for h in body.get("hosts", []) if isinstance(h, str)][:300]
    ask = advisor.model_enabled()          # 不用模型：只查本机证据与名单
    make = {"pending": _pending_item, "suspicious": _suspicious_item, "todirect": _todirect_item}.get(kind)
    if not make or not hosts: raise ApiError("参数不对")
    items = [it for it in (make(ctx, h) for h in hosts) if it]
    if not items: raise ApiError("这些主机已不在清单里（刷新后再试）")
    jid = uuid.uuid4().hex[:12]; single = len(items) == 1
    job = {"total": len(items), "done": 0, "results": {}, "errors": {}, "running": True}
    _JOBS[jid] = job
    payloads = {c: ctx.entries("domain", c) for c in ("proxy", "direct", "reject")}
    def one(it):
        try:
            r = layers.explain_item(it, ctx, payloads, model=ask, include_ctx=single)
            _advice_save(ctx, kind, it["host"], r)
            job["results"][it["host"]] = dict(r, stale="")
        except Exception as e:
            job["errors"][it["host"]] = f"{type(e).__name__}: {e}"
        job["done"] += 1
    def run():
        import concurrent.futures as cf
        with cf.ThreadPoolExecutor(4) as ex: list(ex.map(one, items))
        job["running"] = False
    threading.Thread(target=run, daemon=True).start()
    return {"job": jid, "total": len(items), "ctx_sent": single}

# ---------------- 交给网页 AI：本页要判断的项连同策略复制出去，回复贴回来导入（只选中，不应用）----------------
# 外层 Markdown（策略、回复格式、清单说明），清单本身是 JSON：模型照抄主机名、按字段读证据，都比读表格稳；回复也要求 JSON，程序好读。
# 证据只读缓存，不联网。与问模型一样只给本机事实，不给名单结论（名单是另一层，各自独立）。
# 不外发名单（no_send.txt）里的主机不导出，前后连接与最初出现时的站点按它过滤。
EXPORT_MAX = 150
EXPORT_KINDS = {"pending": "漏网待审（最终落到 MATCH,REJECT 被拒的连接）",
                "suspicious": "地域放行「可疑」（被地域规则直接放行、排序程序认为可疑的主机）",
                "todirect": "地域放行「可改直连」（现在走代理，国内解析到国内节点、直连实测比代理快）"}
EXPORT_CHOICES = {"pending": "proxy（代理）、direct（直连）、reject（拉黑）、keep（不选，留在待审）、ignore（忽略：一次性噪声，不写规则）",
                  "suspicious": "reject（拉黑）、ok（正常，不改规则）",
                  "todirect": "direct（改直连）、proxy（保持代理）、reject（拉黑）"}

def api_export(ctx, body):
    import advisor, evidence
    kind = body.get("kind")
    if kind not in EXPORT_KINDS: raise ApiError("参数不对")
    want = [h for h in body.get("hosts", []) if isinstance(h, str)]
    if not want: raise ApiError("本页没有要判断的项")
    no_send = advisor.load_no_send(); evs = evidence.snapshot(); T = cr.load_traffic(ctx)["hosts"]
    payloads = {c: ctx.entries("domain", c) for c in ("proxy", "direct", "reject")}
    sites = lambda hs, own: list(dict.fromkeys(s for h in hs if not advisor.blocked(h, no_send)
                                               for s in [advisor._site(h)] if s != advisor._site(own)))
    if kind == "pending":
        p = cr.load_pending(ctx.pending); src = {**p["ips"], **p["domains"]}
    elif kind == "suspicious":
        src = {h: dict(rec, _b=b, _why=why) for h, b, sc, why, rec in cr.suggest_routed(ctx, include_reviewed=True)}
    else:
        src = cr.load_routed(ctx.routed)["proxy"]
    items, skipped, gone = [], [], 0
    for h in want:
        if advisor.blocked(h, no_send): skipped.append(h); continue
        r = src.get(h)
        if not r: gone += 1; continue
        if len(items) >= EXPORT_MAX: continue
        it = {"host": h, "count": r.get("count")}
        if kind == "pending":
            if r.get("procs"): it["procs"] = sorted(r["procs"])
            ctxs = sites(r.get("ctx") or [], h)[:6]
            if ctxs: it["ctx_sites"] = ctxs
            if cr.is_ip(h): it["ip_info"] = cr.enrich_ip(h, ip_table())
        elif kind == "suspicious":
            it["now"] = "直连（地域规则判为国内）" if r["_b"] == "direct" else "代理（地域规则判为境外）"
            it["score_reasons"] = r["_why"]
            ss = sites(r.get("sites") or [], h)
            if ss: it["sites_nearby"] = ss
        it["ports"] = sorted(r.get("ports") or [], key=lambda x: (len(x), x))
        facts = []
        if not cr.is_ip(h):
            ev = evidence.collect(h, net=False, cache=evs)
            if ev and kind == "todirect":
                ev = dict(ev, speed=evidence.collect_speed(h, cr.speed_scheme(r.get("ports") or []), None, net=False, cache=evs))
            facts += evidence.describe(ev)
            ss = evidence.same_site(h, payloads)
            if ss: facts.append("同站主机在规则集里的归类：" + "，".join(ss[:8]))
        tl = cr.traffic_line(T.get(h))
        if tl: facts.append(tl)
        if facts: it["facts"] = facts
        items.append(it)
    if not items: raise ApiError("没有可以导出的项" + (f"（{len(skipped)} 项在不外发名单里）" if skipped else "（刷新后再试）"))
    t = open(advisor.NOTES, encoding="utf-8").read()
    text = (advisor._section(t, "提示词：背景与策略") + "\n\n## 回复格式\n\n" + advisor._section(t, "提示词：批量回复格式")
            + f"\n\n## 清单：{EXPORT_KINDS[kind]}，{len(items)} 项\n\n结论从 {EXPORT_CHOICES[kind]} 中选。"
            + "字段：count 累计连接次数，procs 发起进程，ctx_sites 前后连接里的站点，sites_nearby 最初出现时前后连接里的站点，"
            + "score_reasons 排序程序的打分理由，facts 本机证据（国内视角解析、直连实测、流量、同站主机的归类）。\n\n"
            + "```json\n" + json.dumps(items, ensure_ascii=False, indent=1) + "\n```\n")
    return {"text": text, "count": len(items), "skipped": skipped, "gone": gone,
            "truncated": max(0, len(want) - len(skipped) - gone - len(items)), "choices": advisor.CHOICES[kind]}

# ---------------- 地域放行：代理改直连的候选（见 clash_review.direct_candidates）----------------
# 两道关：
#   1. 测速（直连与代理各测 3 次首字节，cr.direct_verdict）：国内解析不到、解析到境外节点的（不测速）、直连连不上、不比代理快的，隐藏，不问模型。
#   2. 过了测速的，按提示词里的策略问模型（kind=todirect，结论 direct / proxy / reject），结果存 advice.json 的 todirect:主机。
#      模型建议保持代理的也隐藏；列表只剩没测的、待问模型的、建议直连或拉黑的（含分歧），最多 TO_DIRECT_TOP 个。
# 隐藏的连同原因一起返回，页面可展开查看。「实测」在后台跑，进度沿用 /api/advice/job 轮询。
def _direct_row(ctx, h, rec, t, owner, ev, a, ph, ids=None):
    import advisor
    gate, speed = cr.direct_verdict(ev, h)
    ident = advisor.identity_get(h, ids)
    ips = (ev or {}).get("cn_ips")
    adv = dict(a, stale=_stale(a, ph)) if a else None
    if gate is None: state, why = "untested", "还没实测"
    elif gate == "keep": state, why = "hidden", speed
    elif not adv or not adv.get("model") or adv["stale"]: state, why = "ask", (adv or {}).get("model_error") or speed   # 过了实测、还没有模型结论
    elif adv["recommend"] == "proxy" and not adv["split"]: state, why = "hidden", "模型建议保持代理"
    else: state, why = "shown", speed
    return {"host": h, "count": rec["count"], "ports": sorted(rec["ports"], key=lambda p: (len(p), p)),
            "down": t.get("down", 0), "conns": t.get("conns", 0), "owner": owner,
            "resolve": (f"{ips[0]}（{(ev.get('cn_asn') or ['运营商未知'])[0]}）" if isinstance(ips, list) and ips else ""),
            "checked": ((ev or {}).get("speed") or {}).get("checked", ""), "speed": speed if gate else "",
            "state": state, "why": why, "advice": adv,
            "identity": {k: ident[k] for k in ("owner", "owner_basis", "function")} if ident else None}

def _direct_rows(ctx):
    import evidence, advisor
    rows, hidden = [], []
    adv = _advice_load(ctx); ph = advisor.advice_version()
    evs = evidence.snapshot(); ids = advisor.identity_all()          # 各读一次，不按主机逐个重读
    for h, rec, t, own in cr.direct_candidates(ctx):
        ev = evidence.collect(h, net=False, cache=evs)
        if ev: ev = dict(ev, speed=evidence.collect_speed(h, cr.speed_scheme(rec["ports"]), None, net=False, cache=evs))
        r = _direct_row(ctx, h, rec, t, own, ev, adv.get(f"todirect:{h}"), ph, ids)
        if r["state"] == "hidden": hidden.append(r)
        elif len(rows) < cr.TO_DIRECT_TOP: rows.append(r)
    return rows, hidden

def api_todirect(ctx, q):
    rows, hidden = _direct_rows(ctx)
    return {"rows": rows, "hidden": hidden, "kept": len(cr.load_keepproxy(ctx)), "top": cr.TO_DIRECT_TOP}

def api_todirect_test(ctx, body):
    """实测：对每项查本机证据（国内解析）→ 过了国内节点一关的测速。只测不问模型：问模型是另一步（「为本页生成」，
    走 api_advice_run），不用模型时就到此为止。页面打开「可改直连」时自动对没实测的项调用。"""
    import evidence, advisor
    want = {h for h in body.get("hosts", []) if isinstance(h, str)}
    items = [x for x in cr.direct_candidates(ctx) if x[0] in want]
    if not items: raise ApiError("这些主机已不在候选里（刷新后再试）")
    proxy = cr.mixed_port_url(ctx); ph = advisor.advice_version(); adv = _advice_load(ctx)
    jid = uuid.uuid4().hex[:12]
    job = {"total": len(items), "done": 0, "results": {}, "errors": {}, "running": True}
    _JOBS[jid] = job
    lock = threading.Lock()
    def measure(x):
        h, rec, t, own = x
        try:
            ev = evidence.collect(h)
            if ev and cr.direct_verdict(dict(ev, speed=None), h)[0] is None:   # 解析不到的、解析到境外节点的不用测速
                ev = dict(ev, speed=evidence.collect_speed(h, cr.speed_scheme(rec["ports"]), proxy))
            row = _direct_row(ctx, h, rec, t, own, ev, adv.get(f"todirect:{h}"), ph)
            with lock: job["results"][h] = row; job["done"] += 1
        except Exception as e:
            with lock: job["errors"][h] = f"{type(e).__name__}: {e}"; job["done"] += 1
    def run():
        import concurrent.futures as cf
        try:
            with cf.ThreadPoolExecutor(6) as ex: list(ex.map(measure, items))   # 测速要准，别开太多并发挤占带宽
        finally:
            job["running"] = False
    threading.Thread(target=run, daemon=True).start()
    return {"job": jid, "total": len(items)}

def api_advice_job(ctx, q):
    job = _JOBS.get(q.get("id", ""))
    if not job: raise ApiError("任务不存在（服务重启过？）")
    res = job["results"]; job["results"] = {}     # 每次只返回新完成的
    return {"total": job["total"], "done": job["done"], "running": job["running"], "results": res, "errors": job["errors"]}

GET = {"/api/status": api_status, "/api/pending": api_pending, "/api/suggest": api_suggest,
       "/api/routed": api_routed, "/api/rules": api_rules, "/api/tidy": api_tidy,
       "/api/lists": api_lists, "/api/advice": api_advice, "/api/advice/job": api_advice_job,
       "/api/todirect": api_todirect, "/api/model": api_model, "/api/blocked": api_blocked}
POST = {"/api/pending/apply": api_pending_apply, "/api/blocked/allow": api_blocked_allow,"/api/pending/unignore": api_unignore,"/api/routed/apply": api_routed_apply, "/api/advice/run": api_advice_run, "/api/todirect/test": api_todirect_test, "/api/export": api_export,
        "/api/rules/add": api_rules_add, "/api/rules/delete": api_rules_delete,
        "/api/rules/move": api_rules_move, "/api/tidy/apply": api_tidy_apply, "/api/tidy/merge": api_tidy_merge,
        "/api/model/set": api_model_set, "/api/model/login": api_model_login}


# ---------------- HTTP（外壳在 web-kit）----------------
class Handler(webkit.Handler):
    signature = SIGNATURE; header = "X-Clash-Review"; web_dir = WEB
    get_routes = GET; post_routes = POST
    ctx = None
    server_version = "clash-review-web"

    def call(self, fn, arg):
        try:
            return fn(self.ctx, arg)
        except cr.DestError as e:          # 写不进规则服务：原因给人看，待审不变
            raise ApiError(f"没有写入：{e}")


def main():
    webkit.setup_log(cr.DATA_DIR)
    ap = argparse.ArgumentParser(prog="clash_review_web", description="clash_review 本地网页界面")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--config-dir", dest="config_dir")
    ap.add_argument("--stop", action="store_true", help="停止正在运行的实例")
    args = ap.parse_args()
    url = f"http://127.0.0.1:{args.port}/"
    if args.stop:
        print("已停止" if webkit.stop(args.port, Handler.header) else "没有在运行"); return
    if webkit.already_running(args.port, SIGNATURE):
        print(f"已在运行：{url}")
        if not args.no_browser: webbrowser.open(url)
        return
    cfg = cr.resolve_config_dir(args.config_dir)
    if not os.path.isfile(os.path.join(cfg, "profiles.yaml")):
        webkit.fail(f"未定位到 Clash Verge 配置目录(缺 profiles.yaml)。当前推断: {cfg}", "Clash Review")
    Handler.ctx = cr.Ctx(cfg); Handler.port = args.port
    Handler.prefs = webkit.Prefs(os.path.join(Handler.ctx.review, "ui_prefs.json"))
    # 空闲退出：推荐、实测等后台任务在跑时不退
    Handler.idle = webkit.IdleWatch(IDLE_MINUTES, busy=lambda: any(j["running"] for j in _JOBS.values()))
    try:
        srv = webkit.bind(args.port, Handler)   # 多线程：推荐任务在后台跑，轮询与其它请求不能被单线程堵住
    except OSError as e:
        webkit.fail(f"端口 {args.port} 用不了（{e}）。换一个：--port 8766", "Clash Review")
    Handler.idle.start(srv)
    if Handler.ctx.dest:                   # 已提交到规则服务的决定：上线后让内核重新取（watch 也在做，重复无害）
        threading.Thread(target=cr.dest_settler, args=(Handler.ctx, threading.Event()), daemon=True).start()
    webkit.log(f"Clash Review 网页已启动：{url}（停止：clash_review_web.py --stop）")
    if not args.no_browser: webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    srv.server_close()
    os._exit(0)      # 停止或空闲退出后立即结束进程：后台任务的工作线程（测速、问模型）不是守护线程，否则会拖着进程继续跑

if __name__ == "__main__":
    main()
