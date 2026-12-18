"""IoT-23 Analytics - dashboard du projet Big Data, branché sur les vraies données.

Lancer depuis la racine du projet :  streamlit run dashboard/app.py
Sources : MongoDB (vue d'ensemble), fichiers qualité + MongoDB (qualité), Neo4j (graphe),
Redis (temps réel), data/processed/ml (ML), fichiers de benchmark (performance). Voir dashboard/data.py.
"""
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import sources as D

INK, MUTED, LINE = "#E6ECF8", "#8D9BBB", "#26325A"
OK, WARN, BAD, ACCENT = "#2FD08A", "#F5B23C", "#FF5A67", "#6C8CFF"
STATE_COLOR = {"ok": OK, "empty": WARN, "down": BAD}

st.set_page_config(page_title="IoT-23 Analytics", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
html, body, .stApp, [class*="css"] { font-family: 'Manrope', sans-serif; }
.stApp { background: #0D1424; }
header[data-testid="stHeader"] { background: transparent; }
.block-container { max-width: 1240px; padding-top: 1.6rem; }
h1, h2, h3 { font-family: 'Manrope', sans-serif !important; letter-spacing: -0.01em; color: #E6ECF8; }
h3 { font-size: 1.05rem !important; margin: 0 0 .3rem !important; }
[data-testid="stSidebar"] { background: #101831; border-right: 1px solid #26325A; }
.brand { font-weight: 800; font-size: 1.3rem; color: #fff; margin-top: .3rem; }
.brand-sub { color: #8D9BBB; font-size: .85rem; margin-bottom: 1.2rem; }
.svc { display:flex; align-items:baseline; gap:8px; margin:.25rem 0; font-size:.86rem; }
.svc b { color:#DCE3F0; min-width:64px; }
.svc i { width:9px; height:9px; border-radius:50%; background:var(--c); flex:none; transform:translateY(1px); }
.svc small { color:#8D9BBB; overflow-wrap:anywhere; }
.banner { display:flex; justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap;
  background:#141C30; border:1px solid #26325A; border-left:6px solid var(--c); border-radius:14px; padding:18px 22px; margin-bottom:16px; }
.banner h1 { margin:0; font-size:1.35rem; font-weight:800; }
.banner p { margin:2px 0 0; color:#8D9BBB; }
.state { display:flex; align-items:center; gap:10px; font-weight:700; color:var(--c); }
.dot { width:11px; height:11px; border-radius:50%; background:var(--c); animation:pulse 1.4s infinite; }
@keyframes pulse { 70% { box-shadow:0 0 0 10px transparent; } 0% { box-shadow:0 0 0 0 var(--c); } }
@media (prefers-reduced-motion: reduce) { .dot { animation:none; } }
.kpi { background:#141C30; border:1px solid #26325A; border-radius:14px; padding:16px 18px; height:100%; }
.kpi span { color:#8D9BBB; font-size:.88rem; font-weight:600; }
.kpi strong { display:block; font:500 1.95rem/1.25 'IBM Plex Mono', monospace; margin:2px 0; overflow-wrap:anywhere; }
.kpi small { color:#8D9BBB; }
.source { color:#8D9BBB; font-size:.82rem; margin-top:.5rem; }
[class*="st-key-p_"], div[data-testid="stVerticalBlockBorderWrapper"] { background:#141C30; border-radius:14px; }
[data-testid="stSidebar"] label p, [data-testid="stSidebar"] span { color:#DCE3F0; }
</style>""", unsafe_allow_html=True)

_n = [0]
ATTACK_FR = {"Malicious": "Malveillant", "Benign": "Bénin"}


# ---------- Composants ----------
def panel(title):
    _n[0] += 1
    box = st.container(border=True, key=f"p_{_n[0]}")
    box.markdown(f"### {title}")
    return box


def style(fig, h=330):
    fig.update_layout(height=h, margin=dict(l=6, r=6, t=8, b=6), paper_bgcolor="rgba(0,0,0,0)",
                      plot_bgcolor="rgba(0,0,0,0)", font=dict(family="Manrope, sans-serif", color=INK, size=13),
                      legend=dict(orientation="h", y=-0.18, title_text=""))
    fig.update_xaxes(gridcolor=LINE, zeroline=False)
    fig.update_yaxes(gridcolor=LINE, zeroline=False)
    return fig


def banner(title, sub, store=None):
    """Bandeau de page ; à droite, l'état de la base qui alimente la page."""
    if store:
        state, detail = D.status()[store]
        c = STATE_COLOR[state]
        txt = {"ok": f"{store} connecté", "empty": f"{store} vide", "down": f"{store} indisponible"}[state]
    else:
        c, txt = ACCENT, "Fichiers du pipeline"
    st.markdown(f"<div class='banner' style='--c:{c}'><div><h1>{title}</h1><p>{sub}</p></div>"
                f"<div class='state'><span class='dot'></span>{txt}</div></div>", unsafe_allow_html=True)


def kpis(items):
    for col, (label, value, note, tone) in zip(st.columns(len(items)), items):
        col.markdown(f"<div class='kpi'><span>{label}</span><strong style='color:{tone}'>{value}</strong>"
                     f"<small>{note}</small></div>", unsafe_allow_html=True)
    st.write("")


def source(text):
    st.markdown(f"<div class='source'>Source des données : {text}</div>", unsafe_allow_html=True)


def export(df, name):
    st.download_button("Exporter en CSV", df.to_csv(index=False).encode("utf-8"), f"{name}.csv", "text/csv",
                       key=f"dl_{name}")


def hbar(df, x, y, color, h=330):
    fig = px.bar(df.sort_values(x), x=x, y=y, orientation="h")
    fig.update_traces(marker_color=color)
    fig.update_layout(xaxis_title="", yaxis_title="")
    return style(fig, h)


def need(store, cmd) -> bool:
    """True si la base est joignable et remplie ; sinon explique quoi lancer."""
    state, detail = D.status()[store]
    if state == "ok":
        return True
    if state == "down":
        st.warning(f"**{store} est injoignable** ({detail}).\n\nDémarrez les services avec `docker compose up -d`, "
                   "puis cliquez sur « Actualiser » dans la barre latérale.")
    else:
        st.info(f"**{store} est connecté mais vide.** Remplissez-le avec :\n\n`{cmd}`")
    return False


def missing_file(what, cmd):
    st.info(f"**{what} introuvable.** Produisez-le avec :\n\n`{cmd}`")


def pct(a, b):
    return f"{100 * a / b:.1f}".replace(".", ",") + " %" if b else "-"


def mo(n):
    return round((n or 0) / 1e6, 1)


# ---------- Pages ----------
def page_overview():
    banner("Vue d’ensemble", "Qui communique, combien, et quelle part du trafic est malveillante.", "MongoDB")
    if not need("MongoDB", "python -m iot23.mongo.load"):
        return
    sc = st.selectbox("Scénario", [D.ALL] + D.quality_scenarios(), key="ov_sc")
    bal = D.mongo("class_balance", sc)
    total = sum(r["total"] for r in bal)
    mal = sum(x["n"] for r in bal for x in r["by_label"] if x["label"] == "Malicious")
    atk = pd.DataFrame(D.mongo("attack_type_profile", sc))
    hosts = D.mongo_distinct_src(sc)
    kpis([("Flows chargés", D.fmt_int(total), f"{len(bal)} scénario(s) IoT-23", INK),
          ("Part malveillante", pct(mal, total), f"{D.fmt_int(mal)} flows malveillants", BAD),
          ("Hôtes sources", D.fmt_int(hosts), "adresses IP distinctes", INK),
          ("Types d’attaque", str(len(atk)), "labels détaillés distincts", WARN)])

    tl = pd.DataFrame(D.mongo("flows_over_time", sc, unit="hour"))
    a, b = st.columns([1.7, 1])
    with a, panel("Flows par heure"):
        if tl.empty:
            st.caption("Aucun flow.")
        else:
            fig = go.Figure()
            fig.add_bar(x=tl["_id"], y=tl["benign"], name="Bénin", marker_color=OK)
            fig.add_bar(x=tl["_id"], y=tl["malicious"], name="Malveillant", marker_color=BAD)
            fig.update_layout(barmode="stack", bargap=0)
            st.plotly_chart(style(fig), width="stretch")
    with b, panel("Équilibre des classes"):
        fig = go.Figure(go.Pie(labels=["Malveillant", "Bénin"], values=[mal, total - mal], hole=.66, sort=False,
                               marker=dict(colors=[BAD, OK], line=dict(color="#141C30", width=3))))
        st.plotly_chart(style(fig), width="stretch")

    a, b = st.columns([1, 1.3])
    with a, panel("Types d’attaque"):
        if atk.empty:
            st.caption("Aucun flow malveillant dans ce scénario.")
        else:
            atk = atk.rename(columns={"_id": "Type d'attaque", "flows": "Flows"})
            st.plotly_chart(hbar(atk, "Flows", "Type d'attaque", BAD), width="stretch")
    with b, panel("Machines les plus actives"):
        tt = pd.DataFrame(D.mongo("top_talkers", sc, limit=10))
        if not tt.empty:
            tt = pd.DataFrame({"Adresse IP": tt["_id"], "Flows": tt["flows"],
                               "Octets émis (Mo)": tt["bytes_sent"].map(mo), "Octets reçus (Mo)": tt["bytes_recv"].map(mo),
                               "Part malveillante (%)": (100 * tt["malicious_flows"] / tt["flows"]).round(1),
                               "Ports distincts": tt["distinct_dst_ports"]})
            st.dataframe(tt, hide_index=True, width="stretch", height=300, column_config={
                "Part malveillante (%)": st.column_config.ProgressColumn(format="%.1f %%", min_value=0, max_value=100)})
            export(tt, "top_talkers")
    source("MongoDB, collection flows (requêtes class_balance, flows_over_time, attack_type_profile, top_talkers)")


def page_quality():
    banner("Qualité et provenance", "Ce qui a été lu, rejeté et chargé, et la preuve que les fichiers n’ont pas changé.")
    qs = D.quality()
    if not qs:
        missing_file("Rapport qualité (data/processed/quality)", "python -m iot23.ingest.parse_conn_log")
        return
    t = D.quality_totals(qs)
    mongo_ok = D.status()["MongoDB"][0] == "ok"
    msc = D.mongo_scenarios() if mongo_ok else {}
    stored = sum(d.get("stored_docs") or 0 for d in msc.values()) if msc else None
    same_hash = sum(1 for q in qs if q["scenario"] in msc and msc[q["scenario"]].get("sha256") == q.get("sha256"))
    kpis([("Lignes lues", D.fmt_int(t["read"]), f"{len(qs)} fichiers conn.log.labeled", INK),
          ("Lignes rejetées", D.fmt_int(t["dropped"]), pct(t["dropped"], t["read"]) + " du total",
           WARN if t["dropped"] else OK),
          ("Documents dans MongoDB", D.fmt_int(stored) if stored is not None else "-",
           "collection flows" if stored is not None else "MongoDB indisponible", OK if stored else MUTED),
          ("Empreintes conformes", f"{same_hash} / {len(qs)}" if msc else "-",
           "SHA-256 fichier = SHA-256 en base" if msc else "MongoDB indisponible",
           OK if msc and same_hash == len(qs) else WARN)])

    a, b = st.columns(2)
    with a, panel("Du fichier brut à MongoDB"):
        steps = ["Lues", "Conservées"] + (["Chargées dans MongoDB"] if stored is not None else [])
        vals = [t["read"], t["kept"]] + ([stored] if stored is not None else [])
        fig = go.Figure(go.Funnel(y=steps, x=vals, marker=dict(color=[ACCENT, OK, OK][:len(vals)]),
                                  textinfo="value+percent initial"))
        st.plotly_chart(style(fig), width="stretch")
    with b, panel("Valeurs manquantes par colonne"):
        miss = pd.DataFrame({"Colonne": list(t["nulls"]),
                             "Part manquante (%)": [round(100 * v / t["read"], 1) for v in t["nulls"].values()]})
        miss = miss.sort_values("Part manquante (%)", ascending=False).head(8)
        st.plotly_chart(hbar(miss, "Part manquante (%)", "Colonne", WARN), width="stretch")

    a, b = st.columns([1, 1.5])
    with a, panel("Motifs de rejet"):
        rej = pd.DataFrame([{"Motif": k, "Lignes": v} for k, v in t["drops"].items()]
                           + [{"Motif": "Ligne mal formée", "Lignes": t["malformed"]},
                              {"Motif": "uid en double", "Lignes": t["dup_uid"]}])
        st.dataframe(rej, hide_index=True, width="stretch")
        if not t["dropped"] and not t["malformed"]:
            st.caption("Aucune ligne rejetée : les fichiers IoT-23 originaux sont propres sur ces scénarios.")
        export(rej, "rejets")
    with b, panel("Provenance des fichiers"):
        def check(q):
            if not msc:
                return "MongoDB indisponible"
            m = msc.get(q["scenario"])
            if m is None:
                return "Non chargé"
            return "Vérifié" if m.get("sha256") == q.get("sha256") else "Différent"
        prov = pd.DataFrame([{"Scénario": q["scenario"], "Lignes": q.get("rows_kept"),
                              "SHA-256": (q.get("sha256") or "")[:16] + "…",
                              "Débit (lignes/s)": q.get("rows_per_sec"),
                              "Parser": q.get("parser_version"), "Contrôle MongoDB": check(q)} for q in qs])
        st.dataframe(prov, hide_index=True, width="stretch")
        export(prov, "provenance")
    source("data/processed/quality/*.json (ingestion) et MongoDB, collection scenarios")


def graph_figure(e: pd.DataFrame, cc_servers: set, scanners: set):
    nodes = sorted(set(e["src"]) | set(e["dst"]))
    pos = D.spring_layout(nodes, list(zip(e["src"], e["dst"])))
    private = {**dict(zip(e["dst"], e["dst_private"])), **dict(zip(e["src"], e["src_private"]))}
    bad = {**dict(zip(e["dst"], e["dst_bad"])), **dict(zip(e["src"], e["src_bad"]))}

    def role(ip):
        if ip in cc_servers:
            return "Serveur C&C"
        if ip in scanners:
            return "Scanner de ports"
        if bad.get(ip):
            return "Appareil infecté" if private.get(ip) else "Hôte externe malveillant"
        return "Appareil interne" if private.get(ip) else "Hôte externe"
    look = {"Serveur C&C": ("#FF9AA2", 22), "Scanner de ports": (WARN, 18), "Appareil infecté": (BAD, 14),
            "Hôte externe malveillant": ("#C2475A", 10), "Appareil interne": (OK, 12), "Hôte externe": (MUTED, 7)}

    fig = go.Figure()
    for lab, col, name in [("Malicious", "rgba(255,90,103,.35)", "Flux malveillants"),
                           ("Benign", "rgba(47,208,138,.35)", "Flux bénins")]:
        sub = e[e["label"] == lab]
        xs, ys = [], []
        for s, d in zip(sub["src"], sub["dst"]):
            xs += [pos[s][0], pos[d][0], None]
            ys += [pos[s][1], pos[d][1], None]
        if xs:
            fig.add_trace(go.Scatter(x=xs, y=ys, mode="lines", name=name, hoverinfo="skip",
                                     line=dict(width=1, color=col)))
    roles = pd.DataFrame({"ip": nodes, "role": [role(n) for n in nodes]})
    for lab, (col, size) in look.items():
        pts = roles[roles["role"] == lab]
        if pts.empty:
            continue
        fig.add_trace(go.Scatter(x=[pos[i][0] for i in pts["ip"]], y=[pos[i][1] for i in pts["ip"]], mode="markers",
                                 name=lab, text=pts["ip"], hovertemplate="%{text}<br>" + lab + "<extra></extra>",
                                 marker=dict(size=size, color=col, line=dict(width=1.5, color="#141C30"))))
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False, scaleanchor="x")
    return style(fig, 540)


def page_graph():
    banner("Graphe de communication", "Qui parle à qui : appareils infectés, scanners et serveurs de commande.", "Neo4j")
    if not need("Neo4j", "python -m iot23.graph.load"):
        return
    summ = pd.DataFrame(D.graph("summary"))
    a, b, c = st.columns([2, 1, 1])
    sc = a.selectbox("Scénario", summ["scenario"].tolist(), key="gr_sc", label_visibility="collapsed")
    only = b.toggle("Trafic malveillant seulement")
    limit = c.select_slider("Arêtes affichées", [50, 100, 150, 250, 400], value=150)

    row = summ[summ["scenario"] == sc].iloc[0]
    infected = D.graph("infected_devices", scenario=sc, limit=10_000)
    scans = pd.DataFrame(D.graph("port_scanners", scenario=sc, limit=10_000))
    scanners = set(scans["scanner"]) if not scans.empty else set()
    pr = D.graph("top_pagerank", scenario=sc, limit=1)
    kpis([("Hôtes", D.fmt_int(row["hosts"]), f"{D.fmt_int(row['private_hosts'])} internes", INK),
          ("Appareils infectés", str(len(infected)), "hôtes internes émettant du trafic malveillant", BAD),
          ("Scanners détectés", str(len(scanners)), "≥ 20 cibles sur un même port", WARN),
          ("Hôte le plus central", pr[0]["ip"] if pr else "-",
           "PageRank maximal" if pr else "lancez python -m iot23.graph.gds --all", BAD if pr else MUTED)])

    cc = pd.DataFrame(D.graph("cc_candidates", scenario=sc, limit=50))
    e = D.graph_edges(sc, only, limit)
    with panel(f"Réseau du scénario : {limit} relations les plus volumineuses"):
        if e.empty:
            st.caption("Aucune relation à afficher.")
        else:
            st.plotly_chart(graph_figure(e, set(cc["server"]) if not cc.empty else set(), scanners), width="stretch")

    a, b = st.columns(2)
    with a, panel("Paires appareil → serveur C&C"):
        if cc.empty:
            st.caption("Aucun flux labellisé C&C dans ce scénario.")
        else:
            cc = cc.rename(columns={"device": "Appareil", "server": "Serveur", "flows": "Flows", "ports": "Ports",
                                    "attack_types": "Labels", "first_seen": "Premier", "last_seen": "Dernier"})
            st.dataframe(cc, hide_index=True, width="stretch")
            export(cc, "cc_candidates")
    with b, panel("Balayages horizontaux"):
        if scans.empty:
            st.caption("Aucune source ne touche 20 hôtes ou plus sur un même port.")
        else:
            sh = scans.head(15).rename(columns={"scanner": "Scanner", "proto": "Proto", "port": "Port",
                                                "targets": "Cibles", "flows": "Flows", "malicious": "Malveillants"})
            st.dataframe(sh, hide_index=True, width="stretch")
            export(sh, "port_scanners")
    comm = pd.DataFrame(D.graph("communities", scenario=sc, limit=10))
    if not comm.empty:
        with panel("Communautés Louvain"):
            st.dataframe(comm.rename(columns={"community": "Communauté", "hosts": "Hôtes",
                                              "malicious_senders": "Émetteurs malveillants",
                                              "private_hosts": "Hôtes internes"}), hide_index=True, width="stretch")
    source("Neo4j, nœuds Host et relations FLOWS_TO (requêtes summary, infected_devices, port_scanners, "
           "cc_candidates, top_pagerank, communities)")


def page_realtime():
    banner("Temps réel", "Compteurs par fenêtre et alertes de balayage, calculés sur le temps des événements.", "Redis")
    if not need("Redis", "python -m iot23.redis_ts.replay run --all --no-stream"):
        return
    a, b = st.columns([2, 1])
    sc = a.selectbox("Scénario", D.redis_scenarios(), key="rt_sc")
    win = {"Minute": 60, "Heure": 3600}[b.radio("Fenêtre", ["Minute", "Heure"], horizontal=True)]
    ts = D.redis_timeseries(sc, win)
    al = D.redis_alerts(sc)
    seuil = st.slider("Seuil d’alerte : cibles distinctes par source et par minute", 50, 1000, 100, step=10)
    shown = al[al["distinct_dsts"] >= seuil] if not al.empty else al
    meta = D.redis_meta(sc)
    peak = ts.loc[ts["flows"].idxmax()] if not ts.empty else None
    kpis([("Événements traités", D.fmt_int(int(meta.get("events", 0))), f"{len(ts)} fenêtres de {win} s", INK),
          ("Pic de flows", D.fmt_int(peak["flows"]) if peak is not None else "-",
           peak["ts"].strftime("%d/%m %H:%M UTC") if peak is not None else "", WARN),
          ("Sources distinctes au pic", D.fmt_int(peak["distinct_src"]) if peak is not None else "-", "HyperLogLog", INK),
          ("Alertes au-dessus du seuil", str(len(shown)), f"sur {len(al)} levées", BAD if len(shown) else OK)])

    a, b = st.columns([1.6, 1])
    with a, panel(f"Flows par {'minute' if win == 60 else 'heure'}"):
        if ts.empty:
            st.caption("Aucun compteur.")
        else:
            fig = go.Figure()
            fig.add_scatter(x=ts["ts"], y=ts["flows"], name="Total", mode="lines", line=dict(color=ACCENT, width=2),
                            fill="tozeroy", fillcolor="rgba(108,140,255,.14)")
            fig.add_scatter(x=ts["ts"], y=ts["malicious"], name="Malveillant", mode="lines",
                            line=dict(color=BAD, width=1.5))
            st.plotly_chart(style(fig), width="stretch")
    with b, panel("Sources les plus actives"):
        top = D.redis_top(sc, "src", 8).rename(columns={"Membre": "IP"})
        if not top.empty:
            st.plotly_chart(hbar(top, "Flows", "IP", ACCENT), width="stretch")

    a, b = st.columns(2)
    with a, panel("Attaquants (flows malveillants)"):
        st.dataframe(D.redis_top(sc, "attackers", 10).rename(columns={"Membre": "IP"}), hide_index=True, width="stretch")
    with b, panel("Ports les plus visés par le trafic malveillant"):
        st.dataframe(D.redis_top(sc, "malports", 10).rename(columns={"Membre": "Proto/port"}),
                     hide_index=True, width="stretch")

    with panel("Alertes de balayage (Redis Stream)"):
        if shown.empty:
            st.info("Aucune alerte à ce seuil. Baissez le seuil pour voir les détections plus discrètes.")
        else:
            tab = pd.DataFrame({
                "Fenêtre (UTC)": shown["ts"].dt.strftime("%d/%m %H:%M"), "Source": shown["src"],
                "Cibles distinctes": shown["distinct_dsts"],
                "Gravité": pd.cut(shown["distinct_dsts"], [0, 2 * seuil, 5 * seuil, float("inf")],
                                  labels=["Moyenne", "Élevée", "Critique"], right=False).astype(str)})
            tab = tab.sort_values("Cibles distinctes", ascending=False)
            st.dataframe(tab, hide_index=True, width="stretch")
            export(tab, "alertes")
    source("Redis : HASH de compteurs, HyperLogLog, ZSET de classement, STREAM d’alertes")


MODEL_FR = {"rf": "Random Forest", "xgb": "XGBoost", "dummy": "Référence (dummy)"}
SPLIT_FR = {"random": "Aléatoire", "time": "Temporel", "scenario": "Par scénario"}


def page_ml():
    banner("Détection par apprentissage", "Random Forest et XGBoost : combien la fuite de données gonfle-t-elle les scores ?")
    runs = D.ml_runs()
    if not runs:
        missing_file("Résultats ML (data/processed/ml/results)",
                     "python -m iot23.ml.train --split time   (puis --split scenario et --split random)")
        return
    res = pd.DataFrame([{"Run": run, "Modèle": MODEL_FR.get(m, m), "model": m,
                         "Découpage": SPLIT_FR.get(j["config"]["split"], j["config"]["split"]),
                         "Précision": r["precision"], "Rappel": r["recall"], "F1": r["f1"], "PR-AUC": r["pr_auc"],
                         "Faux positifs": r["false_positive_rate"], "Entraînement (s)": r.get("fit_seconds"),
                         "Lignes de test": r["support"]["rows"]}
                        for run, j in runs.items() for m, r in j["models"].items()])
    real = res[res["model"] != "dummy"]

    def best(split):
        s = real[real["Découpage"] == split]
        return s.loc[s["F1"].idxmax()] if not s.empty else None
    hard = best("Par scénario")
    if hard is None:
        hard = best("Temporel")
    easy = best("Aléatoire")
    kpis([(f"Meilleur F1, {hard['Découpage'].lower()}" if hard is not None else "Meilleur F1",
           f"{hard['F1']:.3f}".replace(".", ",") if hard is not None else "-",
           f"{hard['Modèle']}, test le plus réaliste" if hard is not None else "lancez --split scenario", OK),
          ("F1, découpage aléatoire", f"{easy['F1']:.3f}".replace(".", ",") if easy is not None else "-",
           "score optimiste" if easy is not None else "lancez --split random", MUTED),
          ("Écart dû à la fuite",
           f"{100 * (easy['F1'] - hard['F1']):+.1f} pts".replace(".", ",") if easy is not None and hard is not None else "-",
           "aléatoire vs découpage réaliste", BAD)])

    a, b = st.columns([1.3, 1])
    with a, panel("F1 selon la méthode de découpage"):
        fig = px.bar(res, x="Découpage", y="F1", color="Modèle", barmode="group",
                     color_discrete_map={"Random Forest": ACCENT, "XGBoost": OK, "Référence (dummy)": "#4A5878"},
                     category_orders={"Découpage": ["Aléatoire", "Temporel", "Par scénario"]})
        fig.update_layout(yaxis_range=[0, 1.05], xaxis_title="", yaxis_title="")
        st.plotly_chart(style(fig), width="stretch")
    with b, panel("Matrice de confusion"):
        opts = [(r.Run, r.model) for r in real.itertuples()]
        run, model = st.selectbox("Run", opts, format_func=lambda o: f"{MODEL_FR.get(o[1], o[1])}, run {o[0]}",
                                  label_visibility="collapsed")
        cm = D.ml_csv(run, "confusion", model)
        if cm is not None:
            fig = px.imshow(cm.to_numpy(), text_auto=",d", x=["Prédit bénin", "Prédit malveillant"],
                            y=["Réel bénin", "Réel malveillant"], color_continuous_scale=[[0, "#1A2440"], [1, ACCENT]])
            fig.update_coloraxes(showscale=False)
            st.plotly_chart(style(fig, 290), width="stretch")
    a, b = st.columns(2)
    with a, panel("Variables les plus utiles"):
        imp = D.ml_csv(run, "importance", model)
        if imp is not None:
            st.plotly_chart(hbar(imp.head(12), "importance", "feature", ACCENT), width="stretch")
    with b, panel("Rappel par type d’attaque"):
        rec = D.ml_csv(run, "by_attack", model)
        if rec is not None and not rec.empty:
            rec = rec.sort_values("recall")
            fig = px.bar(rec, x="recall", y="attack_type", orientation="h", color="recall", hover_data=["rows"],
                         color_continuous_scale=[[0, BAD], [.6, WARN], [1, OK]], range_color=[0, 1])
            fig.update_coloraxes(showscale=False)
            fig.update_layout(xaxis_title="", yaxis_title="", xaxis_range=[0, 1])
            st.plotly_chart(style(fig), width="stretch")
    with panel("Résultats complets"):
        full = res.drop(columns="model")
        st.dataframe(full, hide_index=True, width="stretch",
                     column_config={c: st.column_config.NumberColumn(format="%.3f")
                                    for c in ["Précision", "Rappel", "F1", "PR-AUC", "Faux positifs"]})
        export(full, "resultats_ml")
    source("data/processed/ml/results/<run>/ (metrics.json, confusion_*, importance_*, by_attack_*)")


QUERY_FR = {"by_src_ip": "Par IP source", "by_scenario_1h_window": "Scénario + fenêtre 1 h",
            "by_global_10min_window": "Fenêtre globale 10 min", "by_attack_type": "Par type d’attaque",
            "by_proto_dst_port": "Protocole + port destination"}


def page_perf():
    banner("Performance", "Ce que les index changent, et combien de temps prend chaque étape du pipeline.")
    qs = D.quality()
    ml_fit = sum(r.get("fit_seconds") or 0 for j in D.ml_runs().values() for r in j["models"].values())
    loads = {"Ingestion et nettoyage": sum(q.get("seconds", 0) for q in qs),
             "Chargement MongoDB": (D.bench("mongo_load_metrics.json") or {}).get("load_seconds", 0),
             "Graphe Neo4j": sum(r.get("load_seconds", 0) + r.get("stats_seconds", 0)
                                 for r in D.bench("graph_load_metrics.json") or []),
             "Compteurs Redis": sum(r.get("seconds", 0) for r in D.bench("redis_replay_metrics.json") or []),
             "Entraînement ML": ml_fit}
    steps = pd.DataFrame({"Étape": list(loads), "Durée (s)": [round(v, 1) for v in loads.values()]})
    steps = steps[steps["Durée (s)"] > 0]

    mb = D.bench("mongo_benchmark.json")
    perf = None
    if mb:
        perf = pd.DataFrame([{"Requête": QUERY_FR.get(r["query"], r["query"]),
                              "Sans index (ms)": r["without_index"]["median_ms"],
                              "Avec index (ms)": r["with_index"]["median_ms"], "Gain (×)": r["speedup"],
                              "Docs examinés sans index": r["without_index"]["docs_examined"],
                              "Docs examinés avec index": r["with_index"]["docs_examined"],
                              "Plan (indexé)": r["with_index"]["plan"]} for r in mb["results"]])
    slow = perf.loc[perf["Sans index (ms)"].idxmax()] if perf is not None else None
    kpis([("Gain moyen des index", f"× {perf['Gain (×)'].mean():.0f}" if perf is not None else "-",
           f"sur {len(perf)} requêtes MongoDB" if perf is not None else "benchmark non lancé", OK),
          ("Requête la plus lente", f"{slow['Sans index (ms)']:.0f} ms" if slow is not None else "-",
           f"sans index : {slow['Requête']}" if slow is not None else "", WARN),
          ("Même requête indexée", f"{slow['Avec index (ms)']:.0f} ms" if slow is not None else "-",
           f"gain × {slow['Gain (×)']}" if slow is not None else "", OK),
          ("Pipeline mesuré", f"{steps['Durée (s)'].sum() / 60:.1f} min".replace(".", ","),
           f"{len(steps)} étape(s) sur 5", INK)])

    a, b = st.columns([1.6, 1])
    with a, panel("Temps des requêtes, avec et sans index"):
        if perf is None:
            missing_file("Benchmark MongoDB", "python -m iot23.mongo.benchmark")
        else:
            fig = go.Figure()
            fig.add_bar(x=perf["Requête"], y=perf["Sans index (ms)"], name="Sans index", marker_color=BAD)
            fig.add_bar(x=perf["Requête"], y=perf["Avec index (ms)"], name="Avec index", marker_color=OK)
            fig.update_layout(barmode="group", yaxis_type="log", yaxis_title="ms (échelle log)", xaxis_tickangle=-30)
            st.plotly_chart(style(fig, 380), width="stretch")
    with b, panel("Durée par étape"):
        st.plotly_chart(hbar(steps, "Durée (s)", "Étape", ACCENT, 380), width="stretch")
    if perf is not None:
        with panel("Détail du benchmark MongoDB"):
            st.dataframe(perf, hide_index=True, width="stretch")
            export(perf, "benchmark_mongodb")
    rb = D.bench("redis_benchmark.json")
    if rb:
        with panel("Benchmark Redis vs MongoDB"):
            st.json(rb, expanded=False)
    source("data/processed : quality/*.json, mongo_benchmark.json, mongo_load_metrics.json, "
           "graph_load_metrics.json, redis_replay_metrics.json, redis_benchmark.json, ml/results")


PAGES = {"Vue d’ensemble": page_overview, "Qualité et provenance": page_quality, "Graphe de communication": page_graph,
         "Temps réel": page_realtime, "Détection ML": page_ml, "Performance": page_perf}
with st.sidebar:
    st.markdown("<div class='brand'>IoT-23 Analytics</div><div class='brand-sub'>Plateforme Big Data de détection d’intrusions</div>",
                unsafe_allow_html=True)
    choice = st.radio("Navigation", list(PAGES), label_visibility="collapsed")
    st.write("")
    for name, (state, detail) in D.status().items():
        st.markdown(f"<div class='svc' style='--c:{STATE_COLOR[state]}'><i></i><b>{name}</b><small>{detail}</small></div>",
                    unsafe_allow_html=True)
    if st.button("Actualiser"):
        st.cache_data.clear()
        st.rerun()
PAGES[choice]()
