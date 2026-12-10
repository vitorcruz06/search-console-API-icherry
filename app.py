from concurrent.futures import ThreadPoolExecutor
import datetime
import hashlib
import io
import os
import secrets
import time
from urllib.parse import quote, urlparse

import pandas as pd
import streamlit as st
from google.auth.exceptions import RefreshError
from google.auth.transport.requests import AuthorizedSession, Request
from google_auth_oauthlib.flow import Flow

# Configuração da página Streamlit
st.set_page_config(
    page_title="Google Search Console API | i-Cherry",
    page_icon="🍒",
    layout="wide",
)

SCOPES = ["https://www.googleapis.com/auth/webmasters.readonly"]
CLIENT_SECRETS_FILE = "client_secret.json"
LOCAL_REDIRECT_URI = "http://localhost:8501/"


def _load_oauth_config():
    """Credenciais OAuth: Secrets do Streamlit (online) ou client_secret.json (local).

    Online (Streamlit Cloud), configure em App settings > Secrets:

        [google_oauth]
        client_id = "....apps.googleusercontent.com"
        client_secret = "..."
        redirect_uri = "https://search-console-icherry.streamlit.app/"
    """
    try:
        oauth = st.secrets["google_oauth"]
    except Exception:  # sem secrets.toml (rodando local)
        oauth = None

    if oauth:
        client_config = {
            "web": {
                "client_id": oauth["client_id"],
                "client_secret": oauth["client_secret"],
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        }
        return client_config, oauth["redirect_uri"]

    if os.path.exists(CLIENT_SECRETS_FILE):
        import json

        with open(CLIENT_SECRETS_FILE, encoding="utf-8") as f:
            return json.load(f), LOCAL_REDIRECT_URI

    return None, None


CLIENT_CONFIG, REDIRECT_URI = _load_oauth_config()
if CLIENT_CONFIG is None:
    st.error(
        "Credenciais OAuth não encontradas. Configure [google_oauth] nos Secrets "
        "do Streamlit ou coloque o client_secret.json na pasta do app."
    )
    st.stop()

if REDIRECT_URI.startswith("http://"):
    # Permite OAuth sem HTTPS, apenas para http://localhost (desenvolvimento)
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
# Evita exceção do oauthlib quando o Google devolve os escopos em outra ordem/formato
os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"
API_BASE = "https://www.googleapis.com/webmasters/v3"
LOGIN_TTL_SECONDS = 600  # validade de um link de login pendente

# Dados de IA generativa existem a partir desta data (doc. oficial da API)
GENAI_START_DATE = datetime.date(2026, 5, 18)

# --- APLICAÇÃO DA PALETA DE CORES I-CHERRY ---
NAVY = "#000050"
CORNFLOWER = "#5465FF"
PANTONE_629 = "#93DFE3"
PERIWINKLE = "#788BFF"
LIME_GREEN = "#B0F467"

st.markdown(
    f"""
    <style>
    /* Estilização Customizada i-Cherry */
    h1, h2, h3, .stAppHeader {{
        color: {NAVY} !important;
    }}

    /* Botão Principal */
    div.stButton > button {{
        background-color: {NAVY} !important;
        color: #FFFFFF !important;
        border-radius: 8px !important;
        font-weight: bold !important;
        border: none !important;
        padding: 0.5rem 1rem !important;
        transition: all 0.3s ease !important;
    }}

    div.stButton > button:hover {{
        background-color: {CORNFLOWER} !important;
        color: #FFFFFF !important;
        box-shadow: 0 4px 12px rgba(0,0,80,0.2) !important;
    }}

    /* Botão de login (link_button) */
    div.stLinkButton > a {{
        background-color: {NAVY} !important;
        color: #FFFFFF !important;
        border-radius: 8px !important;
        font-weight: bold !important;
        border: none !important;
    }}
    div.stLinkButton > a:hover {{
        background-color: {CORNFLOWER} !important;
        color: #FFFFFF !important;
    }}

    /* Métricas do Topo */
    [data-testid="stMetricValue"] {{
        color: {NAVY} !important;
        font-weight: bold !important;
    }}
    [data-testid="stMetricLabel"] {{
        color: #4A4A4A !important;
        font-weight: 500 !important;
    }}

    /* Links */
    a {{
        color: {NAVY} !important;
        text-decoration: none !important;
    }}
    a:hover {{
        color: {CORNFLOWER} !important;
    }}

    /* Radio button selecionado */
    div[role="radiogroup"] label[data-baseweb="radio"] div:first-child {{
        background-color: {NAVY} !important;
    }}
    </style>
""",
    unsafe_allow_html=True,
)

OPERATORS_MAP = {
    "Contém": "contains",
    "Exatamente igual": "equals",
    "Não contém": "notContains",
    "Regex (Incluir)": "includingRegex",
    "Regex (Excluir)": "excludingRegex",
}

# Chave = opção da interface. Os valores de "type" seguem a documentação oficial
# (minúsculas/camelCase). "genai" não é um type: usa scope=generativeAi.
SEARCH_TYPE_LABELS = {
    "web": "🌐 Web (Padrão)",
    "image": "🖼️ Imagens",
    "video": "🎥 Vídeos",
    "news": "📰 Notícias",
    "googleNews": "📱 Google Notícias",
    "discover": "📰 Discover",
    "webMultimodal": "🔍 Lens / Multimodal",
    "genai": "🤖 IA Generativa",
}

# Superfícies suportadas por scope=generativeAi
GENAI_SURFACES = {
    "web": "Pesquisa (AI Overviews / AI Mode)",
    "webMultimodal": "Pesquisa multimodal (Lens / Circle to Search)",
    "discover": "Discover (recursos generativos)",
}


class GSCError(Exception):
    """Erro retornado pela API do Search Console."""


# --- AUTENTICAÇÃO ---
@st.cache_resource
def _pending_logins():
    """state -> (code_verifier, timestamp).

    Fica no servidor (compartilhado entre sessões) porque o redirecionamento
    do Google abre uma sessão nova do Streamlit e o session_state se perde.
    Assim o code_verifier do PKCE não precisa trafegar na URL.
    """
    return {}


def get_auth_flow():
    return Flow.from_client_config(
        CLIENT_CONFIG, scopes=SCOPES, redirect_uri=REDIRECT_URI
    )


def build_login_url():
    store = _pending_logins()
    now = time.time()
    for key, (_, ts) in list(store.items()):
        if now - ts > LOGIN_TTL_SECONDS:
            store.pop(key, None)

    # Reaproveita o mesmo link durante esta sessão (o Streamlit reexecuta o
    # script a cada interação; gerar um state novo toda vez é desnecessário).
    cached = st.session_state.get("_login_url")
    if cached and cached[1] in store:
        return cached[0]

    flow = get_auth_flow()
    flow.code_verifier = secrets.token_urlsafe(64)
    state = secrets.token_urlsafe(32)
    auth_url, _ = flow.authorization_url(
        state=state,
        access_type="offline",
        prompt="select_account consent",
    )
    store[state] = (flow.code_verifier, now)
    st.session_state["_login_url"] = (auth_url, state)
    return auth_url


def handle_oauth_callback():
    params = st.query_params

    if "error" in params:
        st.session_state["_auth_error"] = (
            f"O Google recusou o login ({params.get('error')}). Tente novamente."
        )
        st.query_params.clear()
        return

    code = params.get("code")
    if not code:
        return

    state = params.get("state")
    # Limpa a URL antes de tudo: um F5 ou "voltar" não reenviará o mesmo code
    # (código já usado = erro 400 invalid_grant do Google).
    st.query_params.clear()

    # pop() garante que cada code seja trocado uma única vez, mesmo se duas
    # execuções do script chegarem aqui ao mesmo tempo.
    entry = _pending_logins().pop(state, None) if state else None
    if entry is None:
        if "creds" not in st.session_state:
            st.session_state["_auth_error"] = (
                "Este link de login expirou ou já foi usado. Faça login novamente."
            )
        return

    flow = get_auth_flow()
    flow.code_verifier = entry[0]
    try:
        flow.fetch_token(code=code)
    except Exception as e:
        st.session_state["_auth_error"] = f"Erro ao autenticar com o Google: {e}"
        return

    creds = flow.credentials
    identity = creds.refresh_token or creds.token
    st.session_state["creds"] = creds
    st.session_state["user_key"] = hashlib.sha256(identity.encode()).hexdigest()[:16]
    st.session_state.pop("_login_url", None)
    st.session_state.pop("_auth_error", None)
    st.rerun()


def logout():
    st.session_state.clear()


def get_http_session():
    """Sessão HTTP autenticada, reutilizada durante toda a sessão do usuário.

    Reaproveita a conexão TLS e renova o token automaticamente quando expira.
    """
    creds = st.session_state.get("creds")
    if creds is None:
        return None

    if not creds.valid:
        try:
            creds.refresh(Request())
        except RefreshError:
            logout()
            st.session_state["_auth_error"] = "Sua sessão expirou. Faça login novamente."
            return None

    sess = st.session_state.get("_http")
    if sess is None:
        sess = AuthorizedSession(creds)
        st.session_state["_http"] = sess
    return sess


def show_login_screen():
    if os.path.exists("Logo_Azul_Horizontal.png"):
        st.image("Logo_Azul_Horizontal.png", width=250)
    st.title("Google Search Console API")

    expected_host = urlparse(REDIRECT_URI).netloc
    current_host = st.context.headers.get("host", "")
    # Só faz sentido localmente (127.0.0.1 x localhost). Online, o host interno
    # visto pelo Streamlit Cloud pode diferir do domínio público.
    is_local = expected_host.startswith("localhost")
    if is_local and current_host and current_host != expected_host:
        # Redirect URI diferente do cadastrado no Google Cloud = erro 400
        # redirect_uri_mismatch. Força o acesso pelo endereço correto.
        st.warning(
            f"Você abriu o app por **{current_host}**, mas o login do Google só "
            f"funciona em **{expected_host}**. Abra: {REDIRECT_URI}"
        )
        st.stop()

    if "_auth_error" in st.session_state:
        st.error(st.session_state.pop("_auth_error"))

    st.info(
        "Por favor, faça login com sua conta do Google na barra lateral para acessar seus sites do Search Console."
    )
    # link_button abre em nova aba. No Streamlit Cloud o app roda em um iframe
    # que não pode navegar a página inteira, então um link comum não funciona.
    # A nova aba volta do Google já logada (o PKCE fica guardado no servidor).
    st.sidebar.link_button(
        "🔗 Fazer Login com o Google", build_login_url(), width="stretch"
    )
    st.sidebar.caption("O login abre em uma nova aba; continue por ela.")
    st.stop()


handle_oauth_callback()

http = get_http_session()
if http is None:
    show_login_screen()

user_key = st.session_state["user_key"]


# --- CONSULTAS À API ---
# Funções com cache recebem a sessão HTTP como "_sess" (o "_" faz o Streamlit
# ignorá-la no hash). A chave do cache é user_key + parâmetros, então renovar
# o token não invalida o cache. Erros são lançados como exceção, e o Streamlit
# não guarda exceções em cache: uma falha momentânea não fica presa por 10 min.
def _api_request(sess, method, url, body=None, timeout=30):
    for attempt in range(3):
        resp = sess.request(method, url, json=body, timeout=timeout)
        if resp.status_code in (429, 500, 502, 503) and attempt < 2:
            time.sleep(1.5 * (attempt + 1))
            continue
        break
    if resp.status_code != 200:
        try:
            msg = resp.json()["error"]["message"]
        except Exception:
            msg = resp.text[:500]
        raise GSCError(f"Erro na API do Google ({resp.status_code}): {msg}")
    return resp.json()


@st.cache_data(ttl=600, show_spinner=False)
def list_user_sites(_sess, user_key):
    """Lista as propriedades da conta logada: {siteUrl: rótulo}."""
    data = _api_request(_sess, "GET", f"{API_BASE}/sites")
    sites = {}
    for s in data.get("siteEntry", []):
        if s.get("permissionLevel") == "siteUnverifiedUser":
            continue
        url = s["siteUrl"]
        platform = s.get("platformProperty")
        if platform:
            # Propriedades de plataforma (YouTube, Instagram, TikTok, X)
            name = platform.get("platform", "Plataforma")
            sites[url] = f"{name}: {platform.get('handle') or url}"
        else:
            sites[url] = url
    return dict(sorted(sites.items(), key=lambda kv: kv[1].lower()))


def _query(sess, site_url, body, dimensions):
    endpoint = f"{API_BASE}/sites/{quote(site_url, safe='')}/searchAnalytics/query"
    rows = _api_request(sess, "POST", endpoint, body).get("rows", [])
    if not rows:
        return pd.DataFrame()

    data = []
    for row in rows:
        item = dict(zip(dimensions, row["keys"]))
        item["clicks"] = row.get("clicks", 0)
        item["impressions"] = row.get("impressions", 0)
        item["ctr"] = row.get("ctr", 0.0)
        # Posição não vem em Discover, Google Notícias e IA generativa
        if "position" in row:
            item["position"] = row["position"]
        data.append(item)
    return pd.DataFrame(data)


@st.cache_data(ttl=600, show_spinner=False)
def fetch_report(
    _sess,
    user_key,
    site_url,
    periods,
    dimension,
    api_type,
    scope,
    filters_tuple,
):
    """Para cada período ((início, fim), ...), busca a série por data e a
    tabela por dimensão. Todas as requisições rodam em paralelo.

    Retorna uma lista [(df_datas, df_dimensao), ...] na ordem dos períodos.
    """
    base_body = {
        "type": api_type,
        "dataState": "all",
    }
    if scope:
        base_body["scope"] = scope
    if filters_tuple:
        base_body["dimensionFilterGroups"] = [
            {
                "filters": [
                    {"dimension": dim, "operator": op, "expression": expr}
                    for dim, op, expr in filters_tuple
                ]
            }
        ]

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = []
        for start_date, end_date in periods:
            body = {**base_body, "startDate": str(start_date), "endDate": str(end_date)}
            body_dates = {**body, "dimensions": ["date"], "rowLimit": 1000}
            body_dims = {**body, "dimensions": [dimension], "rowLimit": 1000}
            futures.append(
                (
                    executor.submit(_query, _sess, site_url, body_dates, ["date"]),
                    executor.submit(_query, _sess, site_url, body_dims, [dimension]),
                )
            )
        return [(f_dates.result(), f_dims.result()) for f_dates, f_dims in futures]


# --- COMPARAÇÃO DE PERÍODOS ---
COMPARE_LABELS = {
    "previous": "Período anterior",
    "yoy": "Mesmo período do ano anterior",
    "custom": "Personalizado",
}


def parse_date_range(value):
    """date_input devolve 1 data enquanto o usuário ainda escolhe o intervalo."""
    if isinstance(value, tuple) and len(value) == 2:
        return value[0], value[1]
    single = value[0] if isinstance(value, tuple) else value
    return single, single


def shift_year(d, years=-1):
    try:
        return d.replace(year=d.year + years)
    except ValueError:  # 29/02 em ano não bissexto
        return d.replace(year=d.year + years, day=28)


def compare_period_for(start, end, mode, custom_value=None):
    if mode == "previous":
        length = (end - start).days + 1
        prev_end = start - datetime.timedelta(days=1)
        return prev_end - datetime.timedelta(days=length - 1), prev_end
    if mode == "yoy":
        return shift_year(start), shift_year(end)
    return parse_date_range(custom_value)


def fmt_period(period):
    return f"{period[0]:%d/%m/%Y} – {period[1]:%d/%m/%Y}"


def fmt_int(value):
    return f"{value:,.0f}".replace(",", ".")


def summarize(df_dates):
    """Totais do período a partir da série diária."""
    if df_dates is None or df_dates.empty:
        return {"clicks": 0, "impressions": 0, "ctr": 0.0, "position": None}
    clicks = df_dates["clicks"].sum()
    impressions = df_dates["impressions"].sum()
    position = None
    if "position" in df_dates.columns and impressions > 0:
        # Ponderada por impressões (mesmo cálculo do Search Console)
        position = (df_dates["position"] * df_dates["impressions"]).sum() / impressions
    return {
        "clicks": clicks,
        "impressions": impressions,
        "ctr": clicks / impressions * 100 if impressions > 0 else 0.0,
        "position": position,
    }


def pct_change(current, previous):
    if not previous:
        return None
    return (current - previous) / previous * 100


def build_table(df_cur, df_prev, dim):
    """Tabela numérica (ordenável) com colunas de comparação opcionais."""
    df = df_cur.copy() if not df_cur.empty else pd.DataFrame(
        columns=[dim, "clicks", "impressions", "ctr"]
    )
    df["ctr"] = df["ctr"] * 100

    if df_prev is not None:
        prev = df_prev.copy() if not df_prev.empty else pd.DataFrame(
            columns=[dim, "clicks", "impressions", "ctr"]
        )
        prev["ctr"] = prev["ctr"] * 100
        # outer join: mantém também URLs/consultas que só existiam no período
        # de comparação (ex.: páginas que perderam todo o tráfego)
        df = df.merge(prev, on=dim, how="outer", suffixes=("", "_prev"))
        # Garante colunas numéricas mesmo quando um dos períodos veio vazio
        for col in df.columns:
            if col != dim:
                df[col] = pd.to_numeric(df[col], errors="coerce")
        for metric in ("clicks", "impressions"):
            df[f"{metric}_delta"] = df[metric].fillna(0) - df[f"{metric}_prev"].fillna(0)
            prev_vals = df[f"{metric}_prev"].where(df[f"{metric}_prev"] > 0)
            df[f"{metric}_delta_pct"] = df[f"{metric}_delta"] / prev_vals * 100
        if "position" in df.columns and "position_prev" in df.columns:
            df["position_delta"] = df["position"] - df["position_prev"]

    df = df.sort_values(
        ["clicks"] + (["clicks_prev"] if df_prev is not None else []),
        ascending=False,
        na_position="last",
    ).reset_index(drop=True)

    col_name = "Palavra-Chave" if dim == "query" else "Página (URL)"
    names = {
        dim: col_name,
        "clicks": "Cliques",
        "clicks_prev": "Cliques (comp.)",
        "clicks_delta": "Δ Cliques",
        "clicks_delta_pct": "Δ Cliques %",
        "impressions": "Impressões",
        "impressions_prev": "Impressões (comp.)",
        "impressions_delta": "Δ Impressões",
        "impressions_delta_pct": "Δ Impressões %",
        "ctr": "CTR",
        "ctr_prev": "CTR (comp.)",
        "position": "Posição",
        "position_prev": "Posição (comp.)",
        "position_delta": "Δ Posição",
    }
    ordered = [c for c in names if c in df.columns]
    return df[ordered].rename(columns=names)


TABLE_COLUMN_CONFIG = {
    "Cliques": st.column_config.NumberColumn(format="%d"),
    "Cliques (comp.)": st.column_config.NumberColumn(format="%d"),
    "Δ Cliques": st.column_config.NumberColumn(format="%d"),
    "Δ Cliques %": st.column_config.NumberColumn(format="%.1f%%"),
    "Impressões": st.column_config.NumberColumn(format="%d"),
    "Impressões (comp.)": st.column_config.NumberColumn(format="%d"),
    "Δ Impressões": st.column_config.NumberColumn(format="%d"),
    "Δ Impressões %": st.column_config.NumberColumn(format="%.1f%%"),
    "CTR": st.column_config.NumberColumn(format="%.2f%%"),
    "CTR (comp.)": st.column_config.NumberColumn(format="%.2f%%"),
    "Posição": st.column_config.NumberColumn(format="%.2f"),
    "Posição (comp.)": st.column_config.NumberColumn(format="%.2f"),
    "Δ Posição": st.column_config.NumberColumn(
        format="%.2f", help="Negativo = melhorou (subiu no ranking)"
    ),
}


@st.cache_data(show_spinner=False)
def to_excel_bytes(df):
    buffer = io.BytesIO()
    with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="GSC Data")
    return buffer.getvalue()


# --- INTERFACE SIDEBAR ---
with st.sidebar:
    if os.path.exists("Logo_Azul_Horizontal.png"):
        st.image("Logo_Azul_Horizontal.png", width="stretch")
    else:
        st.title("i-Cherry")

    st.subheader("Search Console API")

    if st.button("Logout"):
        logout()
        st.rerun()

    try:
        with st.spinner("Carregando domínios..."):
            sites = list_user_sites(http, user_key)
    except Exception as e:
        st.error(f"Falha ao carregar os domínios: {e}")
        st.stop()

    if not sites:
        st.warning("Nenhum domínio verificado encontrado nesta conta.")
        st.stop()

    selected_site = st.selectbox(
        "Domínio:", list(sites), format_func=lambda url: sites[url]
    )

    search_type = st.selectbox(
        "Tipo de Busca:",
        options=list(SEARCH_TYPE_LABELS),
        format_func=SEARCH_TYPE_LABELS.get,
    )

    is_genai = search_type == "genai"
    if is_genai:
        api_type = st.selectbox(
            "Superfície de IA:",
            options=list(GENAI_SURFACES),
            format_func=GENAI_SURFACES.get,
        )
        scope = "generativeAi"
        st.info(
            "ℹ️ IA Generativa traz apenas cliques, impressões e CTR por URL "
            "(sem consultas e sem posição). AI Overviews e AI Mode vêm somados. "
            f"Dados a partir de {GENAI_START_DATE:%d/%m/%Y}."
        )
    else:
        api_type = search_type
        scope = None

    has_query_support = not is_genai and search_type not in ["discover", "googleNews"]

    if has_query_support:
        metric_mode = st.selectbox(
            "Métricas:",
            ["Palavras-Chave", "Páginas"],
            help="Agrupar por palavra-chave ou URL",
        )
        dimension = "query" if metric_mode == "Palavras-Chave" else "page"
    else:
        if not is_genai:
            st.info("ℹ️ Este tipo de busca não fornece consultas de palavras-chave.")
        dimension = "page"

    st.markdown("---")
    st.subheader("Filtros")

    active_filters = []

    use_url_filter = st.checkbox("Filtrar por URL", value=False)
    if use_url_filter:
        url_op_label = st.selectbox(
            "Operador URL", list(OPERATORS_MAP.keys()), key="url_op"
        )
        url_val = st.text_input(
            "Filtro URL",
            value="",
            placeholder="Ex: /blog/ ou .*categoria.*",
            key="url_val",
        )
        if url_val:
            active_filters.append(
                ("page", OPERATORS_MAP[url_op_label], url_val)
            )

    if has_query_support:
        use_query_filter = st.checkbox(
            "Filtrar por Palavra-Chave", value=False
        )
        if use_query_filter:
            query_op_label = st.selectbox(
                "Operador Consulta", list(OPERATORS_MAP.keys()), key="query_op"
            )
            query_val = st.text_input(
                "Filtro Palavra-Chave",
                value="",
                placeholder="Ex: hb20, comprar.*",
                key="query_val",
            )
            if query_val:
                active_filters.append(
                    ("query", OPERATORS_MAP[query_op_label], query_val)
                )

    st.markdown("---")

    today = datetime.date.today()
    default_end_date = today - datetime.timedelta(days=2)
    default_start_date = default_end_date - datetime.timedelta(days=30)

    dates = st.date_input(
        "Período:",
        value=(default_start_date, default_end_date),
        max_value=today,
    )
    start_d, end_d = parse_date_range(dates)

    compare_on = st.checkbox("Comparar períodos", value=False)
    compare_period = None
    if compare_on:
        compare_mode = st.radio(
            "Comparar com:",
            options=list(COMPARE_LABELS),
            format_func=COMPARE_LABELS.get,
        )
        custom_value = None
        if compare_mode == "custom":
            custom_value = st.date_input(
                "Período de comparação:",
                value=compare_period_for(start_d, end_d, "previous"),
                max_value=today,
                key="compare_dates",
            )
        compare_period = compare_period_for(start_d, end_d, compare_mode, custom_value)
        st.caption(f"Comparando com **{fmt_period(compare_period)}**")

    btn_buscar = st.button("Buscar Dados ✨", type="primary")

# --- CONTEÚDO PRINCIPAL ---
st.title("Google Search Console API")

# LÓGICA DE BUSCA
should_fetch = btn_buscar or "report" not in st.session_state


def clamp_to_genai(period, label):
    """IA generativa só tem dados a partir de GENAI_START_DATE."""
    start, end = period
    if end < GENAI_START_DATE:
        st.warning(
            f"O {label} ({fmt_period(period)}) é anterior a "
            f"{GENAI_START_DATE:%d/%m/%Y} e não tem dados de IA generativa."
        )
        return None
    if start < GENAI_START_DATE:
        st.info(
            f"O {label} foi ajustado para começar em {GENAI_START_DATE:%d/%m/%Y}, "
            "primeiro dia com dados de IA generativa."
        )
        return GENAI_START_DATE, end
    return period


if should_fetch:
    period = (start_d, end_d)
    cmp_period = compare_period
    if is_genai:
        period = clamp_to_genai(period, "período principal") or (
            GENAI_START_DATE,
            max(GENAI_START_DATE, end_d),
        )
        if cmp_period:
            cmp_period = clamp_to_genai(cmp_period, "período de comparação")

    sixteen_months_ago = today - datetime.timedelta(days=486)
    if cmp_period and cmp_period[0] < sixteen_months_ago:
        st.info(
            "O Search Console guarda só ~16 meses de dados: parte do período "
            "de comparação pode vir vazia."
        )

    periods = (period,) + ((cmp_period,) if cmp_period else ())
    filters_tuple = tuple(active_filters) if active_filters else None

    report = {
        "error": None,
        "period": period,
        "compare_period": cmp_period,
        "dimension": dimension,
        "site": selected_site,
        "genai": is_genai,
        "dates": pd.DataFrame(),
        "dims": pd.DataFrame(),
        "dates_prev": None,
        "dims_prev": None,
    }
    try:
        with st.spinner("Buscando dados no Google (Gráfico + Tabela)..."):
            results = fetch_report(
                http,
                user_key,
                selected_site,
                periods,
                dimension,
                api_type,
                scope,
                filters_tuple,
            )
        report["dates"], report["dims"] = results[0]
        if cmp_period:
            report["dates_prev"], report["dims_prev"] = results[1]
    except Exception as e:
        report["error"] = str(e)

    st.session_state["report"] = report

# Recupera da sessão
report = st.session_state["report"]
df_dates = report["dates"]
df_dimensions = report["dims"]
df_dates_prev = report["dates_prev"]
df_dims_prev = report["dims_prev"]
current_dim = report["dimension"]
current_site = report["site"]
current_genai = report["genai"]
comparing = report["compare_period"] is not None

if current_genai:
    st.caption("🤖 Exibindo dados de **IA Generativa** (scope = generativeAi)")

period_text = f"📅 **{fmt_period(report['period'])}**"
if comparing:
    period_text += f"  vs  **{fmt_period(report['compare_period'])}**"
st.markdown(period_text)

tab_mode = st.radio("Modo de Visão:", ["📅 Data", "📊 Tabela"], horizontal=True)

has_prev_data = comparing and not (
    df_dates_prev.empty and df_dims_prev.empty
)

if report["error"]:
    st.error(report["error"])
elif df_dates.empty and df_dimensions.empty and not has_prev_data:
    st.warning(
        "Nenhum dado encontrado para esse domínio/filtro neste período."
    )
else:
    cur = summarize(df_dates)
    prev = summarize(df_dates_prev) if comparing else None

    def delta_pct(metric):
        if prev is None:
            return None
        change = pct_change(cur[metric], prev[metric])
        return f"{change:+.1f}%" if change is not None else None

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Cliques", fmt_int(cur["clicks"]), delta=delta_pct("clicks"))
    col2.metric(
        "Impressões", fmt_int(cur["impressions"]), delta=delta_pct("impressions")
    )
    col3.metric(
        "CTR",
        f"{cur['ctr']:.2f}%",
        delta=(
            f"{cur['ctr'] - prev['ctr']:+.2f} p.p."
            if prev is not None and prev["impressions"] > 0
            else None
        ),
    )
    col4.metric(
        "Pos. Média",
        f"{cur['position']:.1f}" if cur["position"] is not None else "—",
        delta=(
            f"{cur['position'] - prev['position']:+.1f}"
            if prev is not None
            and cur["position"] is not None
            and prev["position"] is not None
            else None
        ),
        # Posição menor é melhor: queda aparece em verde
        delta_color="inverse",
    )
    if comparing:
        st.caption(
            "Variação em relação a "
            f"{fmt_period(report['compare_period'])}. "
            "No período de comparação: "
            f"{fmt_int(prev['clicks'])} cliques, "
            f"{fmt_int(prev['impressions'])} impressões."
        )

    st.markdown("---")

    if "Data" in tab_mode:
        if not df_dates.empty or has_prev_data:
            # graph_objects é bem mais leve de importar que plotly.express
            import plotly.graph_objects as go

            fig = go.Figure()
            cur_start = pd.Timestamp(report["period"][0])

            if not df_dates.empty:
                df_cur_sorted = df_dates.assign(
                    date=pd.to_datetime(df_dates["date"])
                ).sort_values("date")
                fig.add_trace(
                    go.Scatter(
                        x=df_cur_sorted["date"],
                        y=df_cur_sorted["clicks"],
                        mode="lines",
                        name=fmt_period(report["period"]),
                        line=dict(color=NAVY, width=3),
                    )
                )

            if has_prev_data and not df_dates_prev.empty:
                # Sobrepõe o período de comparação alinhado dia a dia ao
                # período principal; o hover mostra a data real.
                prev_start = pd.Timestamp(report["compare_period"][0])
                df_prev_sorted = df_dates_prev.assign(
                    date=pd.to_datetime(df_dates_prev["date"])
                ).sort_values("date")
                fig.add_trace(
                    go.Scatter(
                        x=cur_start + (df_prev_sorted["date"] - prev_start),
                        y=df_prev_sorted["clicks"],
                        customdata=df_prev_sorted["date"].dt.strftime("%d/%m/%Y"),
                        hovertemplate="%{customdata}: %{y}",
                        mode="lines",
                        name=fmt_period(report["compare_period"]),
                        line=dict(color=PERIWINKLE, width=2, dash="dash"),
                    )
                )

            fig.update_layout(
                title="Cliques ao longo do tempo",
                xaxis_title="Data",
                yaxis_title="Cliques",
                hovermode="x unified",
                template="plotly_white",
                legend=dict(orientation="h", y=-0.2),
            )
            st.plotly_chart(fig, width="stretch")

    else:
        if not df_dimensions.empty or has_prev_data:
            df_table = build_table(
                df_dimensions, df_dims_prev if comparing else None, current_dim
            )

            if comparing:
                st.caption(
                    "A API retorna até 1.000 linhas por período. Um valor vazio "
                    "em uma das colunas significa que o item não estava entre "
                    "as 1.000 primeiras linhas daquele período (ou não teve dados)."
                )

            st.dataframe(
                df_table,
                width="stretch",
                hide_index=False,
                column_config=TABLE_COLUMN_CONFIG,
            )

            suffix = "_ia_generativa" if current_genai else ""
            if comparing:
                suffix += "_comparacao"
            st.download_button(
                label="📥 Download Excel",
                data=to_excel_bytes(df_table),
                file_name=f'gsc_data_{current_site.replace("://", "_")}{suffix}.xlsx',
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
