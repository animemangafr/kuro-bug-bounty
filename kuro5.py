
import streamlit as st
import requests
import socket
import ssl
import ipaddress
import json
import io
import os
from datetime import datetime
from urllib.parse import urlparse, urljoin
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer
)

# ==========================================
# KURO BUG BOUNTY AI 5.0
# ==========================================

APP = "KURO BUG BOUNTY AI"
VERSION = "5.0"
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_MODEL = "llama3.2:3b"
HISTORY_FILE = "kuro_history.json"

st.set_page_config(
    page_title=APP,
    page_icon="🛡️",
    layout="wide"
)

# ==========================================
# DESIGN
# ==========================================

st.markdown("""
<style>
.stApp {
    background-color: #080D18;
    color: #E8F0FF;
}
[data-testid="stMetric"] {
    background: #111C2E;
    border: 1px solid #263A57;
    padding: 15px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

# ==========================================
# HISTORIQUE
# ==========================================

def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []

    try:
        with open(HISTORY_FILE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_history(history):
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2, ensure_ascii=False)


if "history" not in st.session_state:
    st.session_state.history = load_history()


# ==========================================
# VALIDATION DU SITE
# ==========================================

def validate_url(url):

    parsed = urlparse(url.strip())

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Utilise une URL HTTP ou HTTPS.")

    if not parsed.hostname:
        raise ValueError("Nom de domaine manquant.")

    if parsed.username or parsed.password:
        raise ValueError("Identifiants dans l'URL interdits.")

    host = parsed.hostname

    if host == "localhost" or host.endswith(".localhost"):
        raise ValueError("Adresse locale interdite.")

    try:
        addresses = socket.getaddrinfo(
            host,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Domaine introuvable.")

    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])

        if not ip.is_global:
            raise ValueError(
                "Adresse IP privée ou non publique interdite."
            )

    return parsed


# ==========================================
# REQUÊTE HTTP CONTRÔLÉE
# ==========================================

def safe_get(url, original_host):

    validate_url(url)

    parsed = urlparse(url)

    if parsed.hostname != original_host:
        raise ValueError(
            "Redirection vers un autre domaine refusée."
        )

    response = requests.get(
        url,
        timeout=10,
        allow_redirects=False,
        verify=True,
        headers={
            "User-Agent": "KURO-Defensive-Audit/5.0"
        }
    )

    if response.status_code in (301, 302, 303, 307, 308):
        raise ValueError(
            "Redirection détectée. Vérifie la destination manuellement."
        )

    return response


# ==========================================
# AJOUT DES OBSERVATIONS
# ==========================================

def add_finding(items, level, title, detail, fix):

    items.append({
        "level": level,
        "title": title,
        "detail": detail,
        "fix": fix
    })


# ==========================================
# SCANNER
# ==========================================

def scan_site(url):

    parsed = validate_url(url)
    host = parsed.hostname

    response = safe_get(url, host)

    results = []
    headers = response.headers
    final = urlparse(response.url)

    # HTTPS

    if final.scheme == "https":
        add_finding(
            results, "INFO",
            "HTTPS activé",
            "La page utilise HTTPS.",
            "Maintenir TLS et le certificat à jour."
        )
    else:
        add_finding(
            results, "HIGH",
            "HTTPS absent",
            "La page utilise HTTP.",
            "Configurer HTTPS avec un certificat valide."
        )

    # HEADERS

    security_headers = {
        "Content-Security-Policy": (
            "MEDIUM",
            "Politique CSP non observée.",
            "Configurer une CSP adaptée."
        ),
        "X-Content-Type-Options": (
            "LOW",
            "Protection MIME non observée.",
            "Ajouter nosniff."
        ),
        "X-Frame-Options": (
            "MEDIUM",
            "Protection anti-framing non observée.",
            "Configurer frame-ancestors dans CSP "
            "ou X-Frame-Options."
        ),
        "Referrer-Policy": (
            "LOW",
            "Politique Referrer non observée.",
            "Configurer Referrer-Policy."
        ),
        "Permissions-Policy": (
            "LOW",
            "Politique des fonctionnalités absente.",
            "Limiter les fonctionnalités navigateur inutiles."
        )
    }

    for header, data in security_headers.items():

        level, detail, fix = data

        if header not in headers:

            add_finding(
                results, level,
                "Header absent : " + header,
                detail,
                fix
            )

        else:

            add_finding(
                results, "INFO",
                "Header présent : " + header,
                "Valeur : " + headers[header][:250],
                "Vérifier que la valeur est adaptée."
            )

    # HSTS

    if final.scheme == "https":

        if "Strict-Transport-Security" not in headers:

            add_finding(
                results, "MEDIUM",
                "HSTS absent",
                "Le header HSTS n'a pas été observé.",
                "Configurer Strict-Transport-Security."
            )

        else:

            add_finding(
                results, "INFO",
                "HSTS présent",
                headers["Strict-Transport-Security"],
                "Vérifier sa durée et ses options."
            )

    # COOKIES

    cookie_headers = response.raw.headers.getlist("Set-Cookie")

    for cookie in cookie_headers:

        name = cookie.split("=", 1)[0].strip()
        lower = cookie.lower()

        if final.scheme == "https" and "secure" not in lower:
            add_finding(
                results, "MEDIUM",
                "Cookie sans Secure",
                "Cookie : " + name,
                "Ajouter l'attribut Secure."
            )

        if "httponly" not in lower:
            add_finding(
                results, "LOW",
                "Cookie sans HttpOnly",
                "Cookie : " + name,
                "Ajouter HttpOnly si JavaScript "
                "n'a pas besoin d'accéder au cookie."
            )

        if "samesite" not in lower:
            add_finding(
                results, "LOW",
                "Cookie sans SameSite",
                "Cookie : " + name,
                "Définir une politique SameSite adaptée."
            )

    # INFORMATIONS SERVEUR

    if "Server" in headers:

        add_finding(
            results, "LOW",
            "Information serveur exposée",
            "Serveur : " + headers["Server"][:150],
            "Limiter les informations techniques exposées."
        )

    # TLS

    if final.scheme == "https":

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (host, final.port or 443),
                timeout=5
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=host
                ) as secure_sock:

                    secure_sock.getpeercert()

            add_finding(
                results, "INFO",
                "Certificat TLS vérifié",
                "La vérification du certificat a réussi.",
                "Surveiller son expiration."
            )

        except (OSError, ssl.SSLError):

            add_finding(
                results, "HIGH",
                "Vérification TLS échouée",
                "Le certificat n'a pas pu être vérifié.",
                "Vérifier la configuration TLS."
            )

    # FICHIERS PUBLICS

    for path in (
        "/robots.txt",
        "/.well-known/security.txt"
    ):

        try:

            file_response = safe_get(
                "https://" + host + path
                if final.scheme == "https"
                else "http://" + host + path,
                host
            )

            if file_response.status_code == 200:

                add_finding(
                    results, "INFO",
                    "Fichier public disponible : " + path,
                    "Le fichier est accessible.",
                    "Vérifier qu'il ne révèle pas "
                    "d'informations confidentielles."
                )

            else:

                add_finding(
                    results, "INFO",
                    "Fichier non disponible : " + path,
                    "Code HTTP : " + str(file_response.status_code),
                    "Aucune correction obligatoire."
                )

        except (ValueError, requests.RequestException):

            add_finding(
                results, "INFO",
                "Fichier non vérifié : " + path,
                "La requête n'a pas abouti.",
                "Vérifier manuellement si nécessaire."
            )

    return {
        "url": response.url,
        "status": response.status_code,
        "date": datetime.now().strftime("%d/%m/%Y %H:%M"),
        "findings": results
    }


# ==========================================
# CERVEAU IA OLLAMA
# ==========================================

def kuro_ai(report):

    prompt = f"""
Tu es KURO, assistant expert en cybersécurité défensive.

Analyse les observations ci-dessous.

Présente :
1. Un résumé général.
2. Les problèmes réellement observés.
3. Les limites de l'analyse.
4. Les corrections recommandées.
5. Les priorités.

Ne fabrique jamais de vulnérabilité.
Un header absent ne prouve pas à lui seul une faille.
Ne prétends jamais certifier la sécurité du site.

Rapport :
{json.dumps(report, ensure_ascii=False)}
"""

    try:

        response = requests.post(
            OLLAMA_URL,
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False
            },
            timeout=180
        )

        response.raise_for_status()

        return response.json().get(
            "response",
            "Aucune réponse de KURO AI."
        )

    except requests.RequestException as error:

        return (
            "KURO AI indisponible. Vérifie Ollama.\n"
            + str(error)
        )


# ==========================================
# RAPPORT PDF
# ==========================================

def create_pdf(report):

    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40
    )

    styles = getSampleStyleSheet()
    story = []

    story.append(
        Paragraph("KURO BUG BOUNTY AI 5.0", styles["Title"])
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph("RAPPORT DE SÉCURITÉ", styles["Heading1"])
    )

    story.append(
        Paragraph(
            "URL : " + escape(report["url"]),
            styles["Normal"]
        )
    )

    story.append(
        Paragraph(
            "Date : " + escape(report["date"]),
            styles["Normal"]
        )
    )

    story.append(
        Paragraph(
            "Code HTTP : " + str(report["status"]),
            styles["Normal"]
        )
    )

    story.append(Spacer(1, 20))

    story.append(
        Paragraph("Observations", styles["Heading1"])
    )

    for item in report["findings"]:

        story.append(
            Paragraph(
                "[" + escape(item["level"]) + "] "
                + escape(item["title"]),
                styles["Heading3"]
            )
        )

        story.append(
            Paragraph(
                escape(item["detail"]),
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                "<b>Correction :</b> "
                + escape(item["fix"]),
                styles["Normal"]
            )
        )

        story.append(Spacer(1, 10))

    story.append(
        Paragraph("Analyse KURO AI", styles["Heading1"])
    )

    ai_text = report.get("ai_analysis", "")

    for line in ai_text.splitlines():

        if line.strip():

            story.append(
                Paragraph(escape(line), styles["Normal"])
            )

            story.append(Spacer(1, 5))

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "Analyse passive non exhaustive. "
            "Les observations ne constituent pas une "
            "certification de sécurité.",
            styles["Italic"]
        )
    )

    doc.build(story)

    return buffer.getvalue()


# ==========================================
# INTERFACE PRINCIPALE
# ==========================================

st.title("🛡️ KURO BUG BOUNTY AI")
st.caption("SECURITY INTELLIGENCE PLATFORM | VERSION 5.0")

with st.sidebar:

    st.title("KURO CONTROL")

    st.write("Version 5.0")

    st.success("Scanner passif")

    st.write("IA : " + OLLAMA_MODEL)

    page = st.radio(
        "Navigation",
        ["Scanner", "Historique", "À propos"]
    )


# ==========================================
# PAGE SCANNER
# ==========================================

if page == "Scanner":

    st.subheader("Nouvelle analyse")

    url = st.text_input(
        "URL du site autorisé",
        placeholder="https://example.com"
    )

    if st.button("🔍 LANCER KURO SCANNER"):

        if not url.strip():

            st.error("Entre une URL.")

        else:

            try:

                with st.spinner("Analyse passive en cours..."):

                    report = scan_site(url.strip())

                with st.spinner("KURO AI réfléchit..."):

                    report["ai_analysis"] = kuro_ai(report)

                st.session_state.last_report = report

                st.session_state.history.insert(0, report)

                st.session_state.history = (
                    st.session_state.history[:50]
                )

                save_history(st.session_state.history)

                st.success("Analyse terminée !")

            except (
                ValueError,
                requests.RequestException
            ) as error:

                st.error(str(error))

    if "last_report" in st.session_state:

        report = st.session_state.last_report
        findings = report["findings"]

        high = sum(x["level"] == "HIGH" for x in findings)
        medium = sum(x["level"] == "MEDIUM" for x in findings)
        low = sum(x["level"] == "LOW" for x in findings)
        info = sum(x["level"] == "INFO" for x in findings)

        st.divider()

        st.subheader("Résultats de l'analyse")

        a, b, c, d = st.columns(4)

        a.metric("Élevé", high)
        b.metric("Moyen", medium)
        c.metric("Faible", low)
        d.metric("Informations", info)

        st.write("Site :", report["url"])
        st.write("HTTP :", report["status"])

        st.subheader("Observations")

        for item in findings:

            with st.expander(
                item["level"] + " — " + item["title"]
            ):

                st.write(item["detail"])
                st.write("Correction :", item["fix"])

        st.divider()

        st.subheader("🧠 Cerveau KURO AI")

        st.write(report["ai_analysis"])

        st.download_button(
            "📄 TÉLÉCHARGER LE RAPPORT PDF",
            data=create_pdf(report),
            file_name="KURO_REPORT.pdf",
            mime="application/pdf"
        )

        st.download_button(
            "📦 TÉLÉCHARGER LE RAPPORT JSON",
            data=json.dumps(
                report,
                ensure_ascii=False,
                indent=2
            ),
            file_name="KURO_REPORT.json",
            mime="application/json"
        )


# ==========================================
# PAGE HISTORIQUE
# ==========================================

elif page == "Historique":

    st.subheader("Historique des analyses")

    if not st.session_state.history:

        st.info("Aucune analyse enregistrée.")

    else:

        for i, report in enumerate(st.session_state.history):

            with st.expander(
                report["date"] + " | " + report["url"]
            ):

                st.write("HTTP :", report["status"])

                st.write(
                    "Observations :",
                    len(report["findings"])
                )

                for item in report["findings"]:

                    st.write(
                        item["level"] + " — " + item["title"]
                    )

                st.download_button(
                    "Télécharger ce rapport PDF",
                    data=create_pdf(report),
                    file_name=f"kuro_report_{i}.pdf",
                    key=f"pdf_{i}"
                )

        if st.button("Effacer l'historique"):

            st.session_state.history = []
            save_history([])
            st.rerun()


# ==========================================
# PAGE INFORMATIONS
# ==========================================

elif page == "À propos":

    st.subheader("À propos de KURO")

    st.write("""
KURO BUG BOUNTY AI 5.0

Modules :
- Scanner HTTP / HTTPS
- Contrôle des headers
- Inspection des cookies
- Vérification TLS
- Fichiers publics standards
- Intelligence artificielle Ollama
- Rapports PDF
- Rapports JSON
- Historique local

Le scanner effectue des contrôles passifs.
Il ne réalise pas d'exploitation de vulnérabilités.
Il ne garantit pas l'absence de failles.
""")

    st.info(
        "Utilise KURO uniquement sur les sites "
        "que tu possèdes ou pour lesquels tu as "
        "une autorisation de test."
    )


st.divider()

st.caption(
    "KURO BUG BOUNTY AI 5.0 | Defensive Security"
)
