"""
Validador de Arquivos - scanner estático de arquivos suspeitos.

- Abre o explorador de arquivos do sistema (tkinter).
- Aceita somente: .pdf, .venv, .vbs, .bat, .htm, .lnk, .py, .exe
- Guarda o arquivo selecionado em variáveis (caminho + conteúdo em bytes).
- Lê o arquivo (SEM executar) e procura indícios de código malicioso.
- PDF: extrai IPs e links e avisa quando há link apontando para um IP.

Dependência opcional (melhora a leitura de PDFs):
    pip install pypdf
"""

import base64
import binascii
import gzip
import hashlib
import html
import ipaddress
import math
import os
import re
import struct
import urllib.parse
import zlib
from collections import Counter
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None


NOME_APP = "Validador de Arquivos"
COR_FUNDO = "#f7f7f7"  # fundo claro do cabeçalho


EXTENSOES_PERMITIDAS = (".pdf", ".venv", ".vbs", ".bat", ".htm", ".lnk", ".py", ".exe")

# Variáveis onde o arquivo fica armazenado
arquivo_selecionado = None   # caminho completo
conteudo_arquivo = None      # conteúdo em bytes

# ----------------------------------------------------------------------------
# Expressões regulares
# ----------------------------------------------------------------------------
# Aceita IPs dentro de nomes de domínio (ex.: 83.191.202.64.host.exemplo.net),
# mas não pega pedaços de números maiores (ex.: 1.2.3.4.5 ou versões 10.0.0.1.2)
RE_IP = re.compile(r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
RE_URL = re.compile(r"(?:https?|ftp)://[^\s\"'<>()\\]+", re.IGNORECASE)

# Padrões suspeitos por tipo: (regex, descrição)
PADROES = {
    ".pdf": [
        (rb"/JavaScript|/JS\b", "Contém JavaScript embutido"),
        (rb"/OpenAction|/AA\b", "Ação automática ao abrir o PDF"),
        (rb"/Launch", "Comando /Launch (pode executar programas)"),
        (rb"/EmbeddedFile", "Arquivo embutido dentro do PDF"),
        (rb"/SubmitForm|/ImportData", "Envio/importação de dados de formulário"),
    ],
    ".vbs": [
        (rb"(?i)WScript\.Shell", "Usa WScript.Shell (execução de comandos)"),
        (rb"(?i)powershell", "Chama PowerShell"),
        (rb"(?i)XMLHTTP|WinHttp|URLDownloadToFile", "Faz requisições/downloads na rede"),
        (rb"(?i)ADODB\.Stream", "Grava arquivos baixados em disco"),
        (rb"(?i)\bExecute\b|\bEval\b", "Executa código dinâmico (Execute/Eval)"),
        (rb"(?i)(Chr\(\d+\)\s*&\s*){4,}", "Ofuscação com Chr() encadeado"),
        (rb"(?i)Scripting\.FileSystemObject", "Manipula arquivos do sistema"),
        (rb"(?i)RegWrite", "Escreve no registro do Windows"),
    ],
    ".bat": [
        (rb"(?i)powershell.*(-enc|-e\s|-nop|-w\s+hidden|downloadstring|iex)",
         "PowerShell oculto/codificado/download"),
        (rb"(?i)certutil.*-urlcache|bitsadmin|curl\s|wget\s", "Baixa arquivos da internet"),
        (rb"(?i)reg\s+add", "Altera o registro do Windows"),
        (rb"(?i)schtasks|\\Startup\\", "Cria persistência (tarefa agendada/Startup)"),
        (rb"(?i)attrib\s+\+h|\+s\s+\+h", "Esconde arquivos"),
        (rb"(?i)\bdel\b.*(/f|/q)|\bformat\s+[a-z]:|rd\s+/s", "Apaga arquivos/pastas em massa"),
        (rb"(?i)net\s+user|net\s+localgroup|netsh\s+(advfirewall|firewall)",
         "Altera usuários/firewall"),
        (rb"(?i)taskkill.*(defender|antivirus|avast|kaspersky)", "Tenta encerrar antivírus"),
    ],
    ".htm": [
        (rb"(?i)<script", "Contém JavaScript"),
        (rb"(?i)\beval\s*\(|unescape\s*\(|atob\s*\(|fromCharCode", "JavaScript ofuscado/dinâmico"),
        (rb"(?i)document\.write", "Injeção de conteúdo via document.write"),
        (rb"(?i)<iframe", "Contém iframe (possível redirecionamento oculto)"),
        (rb"(?i)<meta[^>]+http-equiv=[\"']?refresh", "Redirecionamento automático (meta refresh)"),
        (rb"(?i)window\.location|location\.href", "Redirecionamento via JavaScript"),
        (rb"(?i)<form[^>]+action=", "Formulário que envia dados (possível phishing)"),
        (rb"(?i)<object|<embed|ActiveXObject", "Objetos embutidos / ActiveX"),
    ],
}
PADROES[".venv"] = PADROES[".vbs"] + PADROES[".bat"]  # tratado como script genérico

# Atalhos do Windows: o perigo está no destino e nos argumentos do atalho
PADROES[".lnk"] = [
    (rb"(?i)powershell", "Atalho chama PowerShell"),
    (rb"(?i)(-enc\w*|-encodedcommand)\s", "Comando PowerShell codificado em Base64"),
    (rb"(?i)-w(indowstyle)?\s+hidden|-nop\b|-ep\s+bypass|-executionpolicy\s+bypass",
     "Execução oculta / bypass de política do PowerShell"),
    (rb"(?i)cmd(\.exe)?\s+/[ck]", "Atalho executa comandos via cmd.exe"),
    (rb"(?i)mshta|wscript|cscript", "Chama interpretador de script (mshta/wscript/cscript)"),
    (rb"(?i)rundll32|regsvr32|msiexec", "Usa binário legítimo do Windows para executar código (LOLBin)"),
    (rb"(?i)certutil|bitsadmin|curl\s|wget\s|Invoke-WebRequest|DownloadString|DownloadFile",
     "Baixa arquivos da internet"),
    (rb"(?i)\bIEX\b|Invoke-Expression", "Executa código dinâmico (Invoke-Expression)"),
    (rb"(?i)%temp%|%appdata%|\\AppData\\|\\Temp\\", "Aponta para pasta temporária/AppData"),
]

PADROES[".py"] = [
    (rb"(?i)\bos\.system\s*\(|\bos\.popen\s*\(|\bsubprocess\.", "Executa comandos do sistema"),
    (rb"\beval\s*\(|\bexec\s*\(|\bcompile\s*\(", "Executa código dinâmico (eval/exec/compile)"),
    (rb"(?i)base64\.(b64decode|decodebytes)|\bb64decode\b", "Decodifica Base64 (comum em payloads ofuscados)"),
    (rb"(?i)marshal\.loads|zlib\.decompress|codecs\.decode\([^)]*rot", "Descompacta/desofusca código em tempo de execução"),
    (rb"(?i)pickle\.loads?|__import__\s*\(", "Carregamento dinâmico (pickle/__import__)"),
    (rb"(?i)socket\.socket|\.connect\(\(", "Abre conexão de rede (socket)"),
    (rb"(?i)urllib\.request|requests\.(get|post)|urlretrieve|http\.client",
     "Faz requisições/downloads na rede"),
    (rb"(?i)ctypes|windll|VirtualAlloc|CreateRemoteThread", "Chamadas de baixo nível do Windows (ctypes)"),
    (rb"(?i)winreg|_winreg|CurrentVersion\\Run", "Acessa/altera o registro (persistência)"),
    (rb"(?i)pynput|keyboard\.(hook|on_press)|GetAsyncKeyState", "Possível keylogger"),
    (rb"(?i)ImageGrab|pyautogui\.screenshot|cv2\.VideoCapture", "Captura de tela/webcam"),
    (rb"(?i)Login Data|Cookies|Local State|logins\.json", "Acessa dados de navegadores (senhas/cookies)"),
    (rb"(?i)discord(app)?\.com/api/webhooks|api\.telegram\.org/bot", "Exfiltra dados via webhook Discord/Telegram"),
    (rb"(?i)Fernet|AES\.new|cryptography\.hazmat", "Usa criptografia (verificar se é ransomware)"),
    (rb"(?i)shutil\.rmtree|os\.(remove|unlink)\(", "Apaga arquivos/pastas"),
]


def strings_do_lnk(conteudo):
    """Extrai strings ASCII e UTF-16LE de um atalho .lnk (binário)."""
    achados = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", conteudo):       # UTF-16LE
        achados.append(m.group(0).decode("utf-16le", errors="ignore"))
    for m in re.finditer(rb"[\x20-\x7e]{6,}", conteudo):                # ASCII
        achados.append(m.group(0).decode("ascii", errors="ignore"))
    return "\n".join(dict.fromkeys(achados))  # remove duplicadas, mantém ordem


# ----------------------------------------------------------------------------
# Funções de análise
# ----------------------------------------------------------------------------
def ip_valido(texto):
    try:
        return ipaddress.ip_address(texto)
    except ValueError:
        return None


def extrair_ips(texto):
    """Retorna {ip: 'pública'|'privada/local'} apenas para IPs válidos."""
    achados = {}
    for candidato in set(RE_IP.findall(texto)):
        ip = ip_valido(candidato)
        if ip:
            achados[candidato] = "privada/local" if (ip.is_private or ip.is_loopback) else "pública"
    return achados


def host_da_url(url):
    m = re.match(r"(?i)(?:https?|ftp)://(?:[^@/]+@)?(\[[^\]]+\]|[^:/?#]+)", url)
    return m.group(1).strip("[]") if m else None


def links_com_ip(urls):
    """
    URLs cujo host É um IP ou CONTÉM um IP no nome do domínio
    (ex.: https://83.191.202.64.host.secureserver.net/...).
    Também testa o IP invertido (64.202.191.83), formato usado em DNS reverso.
    Retorna lista de (url, ip, motivo).
    """
    resultado = []
    for url in urls:
        host = host_da_url(url)
        if not host:
            continue
        if ip_valido(host):
            resultado.append((url, host, "o host do link é diretamente um IP"))
            continue
        for ip in RE_IP.findall(host):
            if ip_valido(ip):
                resultado.append((url, ip, f"IP embutido no nome do domínio ({host})"))
                continue
        # Verifica também a ordem invertida dos octetos
        for ip in RE_IP.findall(host):
            invertido = ".".join(reversed(ip.split(".")))
            if ip_valido(invertido) and invertido != ip:
                resultado.append((url, invertido, f"IP (octetos invertidos) no domínio ({host})"))
    return resultado


def texto_do_pdf(conteudo, caminho):
    """Extrai texto, links de anotações e o conteúdo bruto do PDF."""
    partes, links = [], set()
    # 1) leitura estruturada com pypdf (descomprime streams)
    if PdfReader:
        try:
            leitor = PdfReader(caminho)
            for pagina in leitor.pages:
                try:
                    partes.append(pagina.extract_text() or "")
                except Exception:
                    pass
                for anot in pagina.get("/Annots", []) or []:
                    try:
                        obj = anot.get_object()
                        uri = obj.get("/A", {}).get("/URI")
                        if uri:
                            links.add(str(uri))
                    except Exception:
                        pass
        except Exception as e:
            partes.append(f"[Falha ao ler com pypdf: {e}]")
    # 2) leitura bruta (pega /URI (...) e IPs fora dos streams comprimidos)
    bruto = conteudo.decode("latin-1", errors="replace")
    for m in re.finditer(r"/URI\s*\(([^)]+)\)", bruto):
        links.add(m.group(1))
    partes.append(bruto)
    return "\n".join(partes), links


# ----------------------------------------------------------------------------
# MOTOR DE ANÁLISE PARA ARQUIVOS QUE NÃO SÃO PDF (v5)
#   - lê UTF-16 / UTF-8 / ANSI corretamente
#   - desofusca (Base64, Chr(), fromCharCode, escapes, entidades HTML, variáveis do .bat)
#   - regras com PESO + combinações (ex.: "baixa" + "executa" = downloader)
#   - análise de executáveis .exe/.dll (cabeçalho PE, entropia, APIs, empacotadores)
#   - detecta extensão falsa (ex.: um .htm que na verdade é um .exe)
#   - mostra SHA-256 / MD5 para conferência no VirusTotal
# ----------------------------------------------------------------------------
LIMITE_ANALISE = 40 * 1024 * 1024          # analisa no máximo os primeiros 40 MB
EXTENSOES_TEXTO = (".vbs", ".bat", ".htm", ".py", ".venv")

# URLs "normais" que aparecem dentro de qualquer .exe (só para não poluir a lista)
URLS_COMUNS = ("schemas.microsoft.com", "www.w3.org", "digicert.com", "verisign.com",
               "sectigo.com", "globalsign.com", "symantec.com", "thawte.com", "usertrust.com",
               "comodoca.com", "crl.microsoft.com", "go.microsoft.com", "ocsp.", "purl.org",
               "schemas.openxmlformats.org", "xml.org", "microsoft.com/pki")

# Cada regra: (regex, descrição, peso, tag)
#   peso: 1 = indício fraco | 2 = suspeito | 3 = forte | 4 = crítico
#   tag : usada para detectar COMBINAÇÕES (download+exec, ofuscação+exec, ...)
_REGRAS_GLOBAIS = [
    (r"powershell|pwsh", "Chama PowerShell", 1, "exec"),
    (r"\s-e[a-z]{0,15}\s+[A-Za-z0-9+/=]{30,}", "PowerShell com comando codificado em Base64", 4, "ofusc"),
    (r"-w(?:indowstyle)?\s+hidden|-win\s+hidden|-nop(?:rofile)?\b|-ep\s+bypass|-executionpolicy\s+bypass|-noni(?:nteractive)?\b",
     "PowerShell oculto / sem perfil / bypass de política", 2, "oculto"),
    (r"\biex\b|invoke-expression", "Executa texto como código (IEX / Invoke-Expression)", 3, "exec"),
    (r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|net\.webclient|start-bitstransfer",
     "Baixa conteúdo da internet (PowerShell/.NET)", 3, "download"),
    (r"frombase64string", "Decodifica Base64 em tempo de execução", 3, "ofusc"),
    (r"add-mppreference|set-mppreference|disablerealtimemonitoring|exclusionpath",
     "Mexe nas exclusões/proteção do Windows Defender", 4, "evasao"),
    (r"certutil[^\n]*(?:-urlcache|-decode|-f\s+http)", "certutil usado para baixar/decodificar arquivos", 3, "download"),
    (r"bitsadmin[^\n]*/transfer", "bitsadmin baixando arquivos", 3, "download"),
    (r"\bmshta\b", "Usa mshta (executa HTA/script, inclusive remoto)", 3, "exec"),
    (r"regsvr32[^\n]*(?:/i:|scrobj|http)", "regsvr32 carregando script remoto (técnica Squiblydoo)", 4, "exec"),
    (r"rundll32[^\n]*javascript:", "rundll32 executando JavaScript", 4, "exec"),
    (r"wmic[^\n]*(?:process\s+call\s+create|shadowcopy\s+delete)", "WMIC criando processo / apagando cópias de sombra", 3, "exec"),
    (r"https?://[^\s\"'<>()]+?\.(?:exe|dll|scr|ps1|vbs|vbe|bat|cmd|hta|jar|msi|jse|wsf|zip|rar|7z)(?:[?#\s\"'<>)]|$)",
     "Link direto para executável/script/arquivo compactado", 3, "download"),
    (r"pastebin\.com/raw|raw\.githubusercontent\.com|cdn\.discordapp\.com/attachments|media\.discordapp\.net/attachments|transfer\.sh|anonfiles|gofile\.io|temp\.sh|ngrok|duckdns\.org|no-ip\.(?:org|com|biz)|ddns\.net|serveo\.net|trycloudflare\.com|bit\.ly|tinyurl\.com|is\.gd|cutt\.ly|\bt\.co/",
     "Link para serviço muito usado para hospedar payloads / C2 / encurtador", 2, "download"),
    (r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot", "Envia dados para webhook do Discord/Telegram (exfiltração)", 4, "exfil"),
    (r"\.onion\b", "Endereço da rede Tor (.onion)", 3, "exfil"),
    (r"currentversion\\+run(?:once)?\b|\\startup\\|schtasks[^\n]*/create|shell:startup",
     "Cria persistência (Run / Startup / tarefa agendada)", 3, "persist"),
    (r"vssadmin[^\n]*delete\s+shadows|wbadmin[^\n]*delete|bcdedit[^\n]*recoveryenabled\s+no|wevtutil[^\n]*\scl\b|cipher\s+/w",
     "Apaga backups/logs (típico de ransomware)", 4, "ransom"),
    (r"netsh[^\n]*(?:advfirewall[^\n]*(?:off|allow)|firewall[^\n]*(?:disable|add))", "Altera o firewall", 3, "evasao"),
    (r"taskkill[^\n]*(?:defender|msmpeng|antivirus|avast|avg|kaspersky|mcafee|norton|eset|bitdefender|malwarebytes)|sc\s+(?:stop|delete|config)\s+(?:windefend|wscsvc|sense)|net\s+stop\s+(?:windefend|mpssvc)",
     "Tenta desativar antivírus/Defender", 4, "evasao"),
    (r"mimikatz|sekurlsa|procdump[^\n]*lsass|comsvcs\.dll[^\n]*minidump",
     "Roubo de credenciais (mimikatz / dump do lsass)", 4, "cred"),
    (r"login\s+data|\\local\s+state|logins\.json|cookies\.sqlite|wallet\.dat|\\exodus\\|metamask",
     "Acessa senhas/cookies/carteiras de navegador", 4, "cred"),
    (r"net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators", "Cria usuário / adiciona administrador", 3, "persist"),
    (r"this program cannot be run in dos mode", "Contém um executável (cabeçalho PE) embutido", 4, "dropper"),
    (r"%temp%|%appdata%|%localappdata%|%programdata%|%public%|\\appdata\\|\\temp\\",
     "Usa pastas temporárias/AppData (onde malwares costumam se gravar)", 1, ""),
]

_REGRAS_TIPO = {
    ".vbs": [
        (r"createobject\s*\(\s*[\"']wscript\.shell[\"']\s*\)", "Cria WScript.Shell (executa comandos)", 2, "exec"),
        (r"\b\w+\.(?:run|exec)\s*[\(\"']", "Executa programas/comandos (.Run / .Exec)", 2, "exec"),
        (r"msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|microsoft\.xmlhttp|urldownloadtofile|internetexplorer\.application",
         "Faz requisições HTTP / downloads", 3, "download"),
        (r"adodb\.stream", "Usa ADODB.Stream (grava em disco o que foi baixado)", 3, "dropper"),
        (r"\bexecuteglobal\b|\bexecute\s*\(?\s*[a-z\"(]|\beval\s*\(", "Executa código dinâmico (Execute / Eval)", 3, "exec"),
        (r"(?:chrw?\(\s*\d+\s*\)\s*&\s*){4,}", "Ofuscação com Chr() encadeado", 3, "ofusc"),
        (r"scripting\.filesystemobject", "Manipula arquivos (FileSystemObject)", 1, ""),
        (r"regwrite", "Escreve no registro do Windows", 3, "persist"),
        (r"winmgmts|win32_process|win32_shadowcopy", "Usa WMI", 2, "exec"),
        (r"shell\.application|\.shellexecute", "Usa Shell.Application / ShellExecute", 2, "exec"),
        (r"on\s+error\s+resume\s+next", "Oculta erros (On Error Resume Next)", 1, "oculto"),
        (r"wscript\.sleep\s*\(?\s*\d{4,}", "Espera longa (evasão de sandbox)", 1, "evasao"),
    ],
    ".bat": [
        (r"\bstart\s+(?:\"\"\s+)?/(?:b|min)\b", "Inicia processos em segundo plano/minimizado", 1, "oculto"),
        (r"attrib\s+[^\n]*\+[hs]", "Esconde arquivos (attrib +h/+s)", 2, "oculto"),
        (r"\bdel\b[^\n]*/[fqs]|\brd\s+/s|\brmdir\s+/s|format\s+[a-z]:", "Apaga arquivos/pastas em massa", 2, ""),
        (r"reg\s+add[^\n]*(?:\\run|disabletaskmgr|disableregistrytools|disableantispyware)",
         "Altera o registro (persistência / desativa ferramentas)", 3, "persist"),
        (r"reg\s+add", "Altera o registro", 1, ""),
        (r"copy\s+[^\n]*(?:startup|%appdata%|%temp%)|xcopy[^\n]*startup", "Copia arquivo para Startup/AppData/Temp", 3, "persist"),
        (r"(?:%[a-z0-9_]{1,15}%){25,}|%[a-z0-9_]+:~-?\d+(?:,-?\d+)?%",
         "Ofuscação de variáveis do batch (%var:~n,m%)", 3, "ofusc"),
        (r"\bcurl\s|\bwget\s", "Baixa arquivos (curl/wget)", 3, "download"),
        (r"\bstart\s+[^\n]*\.(?:exe|vbs|ps1|hta|scr)|\bcall\s+[^\n]*\.(?:exe|vbs|ps1|bat)", "Inicia executável/script", 1, "exec"),
    ],
    ".htm": [
        (r"<script", "Contém JavaScript", 1, ""),
        (r"\beval\s*\(|\bnew\s+function\s*\(", "JavaScript dinâmico (eval / new Function)", 2, "exec"),
        (r"\bunescape\s*\(|\batob\s*\(|string\.fromcharcode|(?:\\x[0-9a-f]{2}){10,}|(?:\\u[0-9a-f]{4}){10,}",
         "JavaScript ofuscado (unescape / atob / fromCharCode / escapes)", 3, "ofusc"),
        (r"document\.write\s*\(\s*(?:unescape|atob|string\.fromcharcode)", "document.write com conteúdo decodificado (injeção)", 4, "ofusc"),
        (r"<iframe[^>]*(?:width\s*=\s*[\"']?0|height\s*=\s*[\"']?0|display\s*:\s*none|visibility\s*:\s*hidden)",
         "iframe oculto", 4, "oculto"),
        (r"<iframe", "Contém iframe", 1, ""),
        (r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh[^>]*url\s*=", "Redirecionamento automático (meta refresh)", 2, "redir"),
        (r"window\.location|document\.location|location\.(?:href|replace|assign)", "Redirecionamento via JavaScript", 1, "redir"),
        (r"<input[^>]+type\s*=\s*[\"']?password", "Campo de senha (possível phishing)", 2, "cred"),
        (r"<form[^>]+action\s*=\s*[\"']?(?:https?:)?//", "Formulário que envia dados para site externo", 3, "cred"),
        (r"createobjecturl|mssaveoropenblob|mssaveblob", "HTML smuggling: monta e baixa arquivo pelo navegador", 3, "download"),
        (r"\.download\s*=|<a[^>]+\sdownload", "Dispara download automático", 1, "download"),
        (r"clipboard\.writetext|execcommand\(\s*[\"']copy", "Copia texto para a área de transferência (técnica ClickFix)", 3, "exec"),
        (r"win(?:dows)?\s*\+\s*r\b|ctrl\s*\+\s*v|pressione\s+win|press\s+win", "Instrui a vítima a colar/executar um comando (ClickFix)", 3, "exec"),
        (r"activexobject|wscript\.shell|<hta:application|\.shellexecute", "ActiveX / HTA (execução de programas)", 4, "exec"),
        (r"<object|<embed", "Objetos embutidos", 1, ""),
        (r"document\.cookie|localstorage\.", "Lê cookies/armazenamento local", 2, "cred"),
        (r"(?:update|atualiza)[^<]{0,40}(?:browser|navegador|flash|chrome|java)|verify\s+your|verifique\s+sua\s+conta|account\s+(?:suspended|locked)|conta\s+(?:suspensa|bloqueada)",
         "Texto típico de engenharia social (falsa atualização / conta bloqueada)", 2, "cred"),
        (r"<script[^>]+src\s*=\s*[\"']?https?://\d{1,3}(?:\.\d{1,3}){3}", "Script carregado direto de um endereço IP", 4, "download"),
    ],
    ".py": [
        (r"\bos\.system\s*\(|\bos\.popen\s*\(|\bsubprocess\.|\bPopen\s*\(", "Executa comandos do sistema", 2, "exec"),
        (r"\beval\s*\(|\bexec\s*\(|\bcompile\s*\(", "Executa código dinâmico (eval / exec / compile)", 2, "exec"),
        (r"base64\.(?:b64decode|decodebytes|urlsafe_b64decode)|\bb64decode\b|bytes\.fromhex|binascii\.unhexlify",
         "Decodifica dados (Base64/hex) em tempo de execução", 2, "ofusc"),
        (r"marshal\.loads|zlib\.decompress|lzma\.decompress|codecs\.decode\([^)]*rot",
         "Descompacta/desofusca código em tempo de execução", 3, "ofusc"),
        (r"pickle\.loads?|__import__\s*\(|getattr\s*\(\s*__builtins__|__builtins__",
         "Carregamento dinâmico / acesso a builtins (ofuscação)", 3, "ofusc"),
        (r"(?:exec|eval)\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)[^\n]{0,120}",
         "Baixa código da internet e executa na hora", 4, "download"),
        (r"urlretrieve|urlopen\([^\n]{0,80}\)\.read\(\)", "Baixa arquivo/conteúdo da internet", 2, "download"),
        (r"requests\.(?:get|post)|http\.client|httpx\.|urllib\.request", "Faz requisições na rede", 1, "net"),
        (r"socket\.socket[\s\S]{0,600}(?:subprocess|os\.system|popen|cmd\.exe)|pty\.spawn|os\.dup2",
         "Possível reverse shell (socket + shell)", 4, "c2"),
        (r"ctypes|windll|virtualalloc|createremotethread|rtlmovememory", "Chamadas de baixo nível do Windows / injeção", 3, "exec"),
        (r"winreg|_winreg", "Acessa o registro do Windows", 2, "persist"),
        (r"pynput|keyboard\.(?:hook|on_press)|getasynckeystate", "Possível keylogger", 4, "cred"),
        (r"imagegrab|pyautogui\.screenshot|cv2\.videocapture|mss\.mss", "Captura de tela/webcam", 3, "cred"),
        (r"sqlite3[^\n]*(?:login\s+data|cookies)|cryptunprotectdata", "Extrai senhas de navegadores (DPAPI/SQLite)", 4, "cred"),
        (r"fernet|aes\.new|cryptography\.hazmat", "Usa criptografia (verificar se é ransomware)", 2, "ransom"),
        (r"os\.walk\s*\([^\n]*\)[\s\S]{0,400}(?:encrypt|fernet|\.locked|\.enc\b)",
         "Percorre pastas e criptografa arquivos (ransomware)", 4, "ransom"),
        (r"shutil\.rmtree|os\.(?:remove|unlink)\(", "Apaga arquivos/pastas", 1, ""),
    ],
    ".lnk": [
        (r"cmd(?:\.exe)?\s+/[ck]\b", "Atalho executa comandos via cmd.exe", 2, "exec"),
        (r"\bwscript\b|\bcscript\b", "Atalho chama wscript/cscript", 2, "exec"),
        (r"rundll32|regsvr32|msiexec", "Usa binário legítimo do Windows para executar código (LOLBin)", 2, "exec"),
        (r"\s{150,}", "Argumentos com enorme sequência de espaços (esconde o comando nas propriedades)", 3, "ofusc"),
    ],
    ".exe": [
        (r"cmd(?:\.exe)?\s+/[ck]\b", "Executa comandos via cmd.exe", 2, "exec"),
    ],
}
_REGRAS_TIPO[".venv"] = (_REGRAS_TIPO[".vbs"] + _REGRAS_TIPO[".bat"] +
                         _REGRAS_TIPO[".htm"] + _REGRAS_TIPO[".py"])  # formato desconhecido: aplica tudo

REGRAS_COMPILADAS = {
    ext: [(re.compile(rx, re.IGNORECASE), desc, peso, tag)
          for rx, desc, peso, tag in (_REGRAS_GLOBAIS + lista)]
    for ext, lista in _REGRAS_TIPO.items()
}
REGRAS_COMPILADAS["_globais"] = [(re.compile(rx, re.IGNORECASE), d, p, t) for rx, d, p, t in _REGRAS_GLOBAIS]

RE_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
RE_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){24,}(?![0-9A-Fa-f])")
RE_RANSOM_TXT = re.compile(r"your files (?:have been|are)|files (?:have been )?encrypted|decrypt|bitcoin|\bbtc\b|ransom|\.locked\b|\.crypt\b|restore[_ ]files|recover[_ ]files|\.onion")
RE_OFUSCADOR_NET = re.compile(r"confuserex|confuser\.core|smartassembly|eazfuscator|dotnetreactor|\.net reactor|agile\.net|ilprotector|babel(?:\.net)?\s+obfuscator|obfuscated\s+by|cryptoobfuscator|dotfuscator")
RE_DUPLA_EXT = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|mp[34]|zip|rar)\s*\.(?:lnk|exe|scr|bat|cmd|vbs|htm|py)$", re.IGNORECASE)


# ---------------------------- utilidades -------------------------------------
def entropia(dados):
    """Entropia de Shannon (0 a 8). Acima de ~7,2 costuma indicar dados compactados/criptografados."""
    if not dados:
        return 0.0
    total = len(dados)
    return -sum((n / total) * math.log2(n / total) for n in Counter(dados).values())


def tipo_real(c):
    """Identifica o tipo verdadeiro do arquivo pelo cabeçalho (não pela extensão)."""
    if c[:2] == b"MZ":
        return "executável Windows (PE/MZ)"
    if c[:4] == b"%PDF":
        return "PDF"
    if c[:4] == b"L\x00\x00\x00" and c[4:8] == b"\x01\x14\x02\x00":
        return "atalho do Windows (.lnk)"
    if c[:4] == b"PK\x03\x04":
        return "ZIP / Office / JAR"
    if c[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "documento Office antigo (OLE2)"
    if c[:4] == b"\x7fELF":
        return "executável Linux (ELF)"
    if c[:6] == b"Rar!\x1a\x07":
        return "RAR"
    if c[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7-Zip"
    return None


def decodificar_texto(c):
    """Decodifica texto detectando UTF-16 (muito usado em .vbs/.bat/.htm de malware) e UTF-8."""
    if c[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return c.decode("utf-16", errors="replace").replace("\x00", ""), "UTF-16 (com BOM)"
    amostra = c[:4000]
    if amostra and amostra.count(b"\x00") > len(amostra) * 0.25:
        enc = "utf-16-le" if amostra[1:2] == b"\x00" else "utf-16-be"
        return c.decode(enc, errors="replace").replace("\x00", ""), "UTF-16 (sem BOM)"
    if c[:3] == b"\xef\xbb\xbf":
        return c.decode("utf-8-sig", errors="replace").replace("\x00", ""), "UTF-8 (com BOM)"
    try:
        return c.decode("utf-8").replace("\x00", ""), "UTF-8"
    except UnicodeDecodeError:
        return c.decode("cp1252", errors="replace").replace("\x00", ""), "ANSI (cp1252)"


def strings_binario(c, minimo=5, limite_chars=12_000_000):
    """Extrai strings ASCII e UTF-16LE de um binário (.exe/.dll)."""
    achados, total = [], 0
    padroes = (re.compile(rb"(?:[\x20-\x7e]\x00){" + str(minimo).encode() + rb",}"),
               re.compile(rb"[\x20-\x7e]{" + str(minimo).encode() + rb",}"))
    for i, rx in enumerate(padroes):
        for m in rx.finditer(c):
            s = m.group(0).decode("utf-16le" if i == 0 else "ascii", errors="ignore")
            achados.append(s)
            total += len(s)
            if total > limite_chars:
                break
    return "\n".join(dict.fromkeys(achados))


# ---------------------------- desofuscação -----------------------------------
def _expandir_bat(t):
    """Resolve  set "a=power"  +  %a%shell  e  %var:~0,3%  em arquivos .bat."""
    variaveis = {}
    for m in re.finditer(r'(?im)^\s*@?set\s+(?:/a\s+)?"?([A-Za-z0-9_]+)=([^\r\n"]*)"?', t):
        variaveis[m.group(1).lower()] = m.group(2)
    if not variaveis:
        return t

    def troca(m):
        valor = variaveis.get(m.group(1).lower())
        if valor is None:
            return m.group(0)
        if m.group(2) is None:
            return valor
        ini = int(m.group(2))
        ini = max(len(valor) + ini, 0) if ini < 0 else ini
        if m.group(3) is None:
            return valor[ini:]
        n = int(m.group(3))
        return valor[ini:ini + n] if n >= 0 else valor[ini:len(valor) + n]

    padrao = re.compile(r"%([A-Za-z0-9_]+)(?::~(-?\d+)(?:,(-?\d+))?)?%")
    for _ in range(3):
        t = padrao.sub(troca, t)
    return t


def _normalizar(t, ext):
    """Remove ofuscações simples e devolve o texto 'limpo'."""
    n = t
    if "&#" in n or "&amp;" in n or "&lt;" in n:
        n = html.unescape(n)
    n = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), n)
    n = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), n)

    def _fcc(m):
        saida = []
        for num in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1)):
            try:
                v = int(num, 16) if num.lower().startswith("0x") else int(num, 10)
                if 0 < v < 0x110000:
                    saida.append(chr(v))
            except ValueError:
                pass
        return '"' + "".join(saida) + '"'

    n = re.sub(r"fromcharcode\s*\(([\d\s,xXa-fA-F]+)\)", _fcc, n, flags=re.IGNORECASE)

    def _chr(m):
        nums = re.findall(r"\d+", m.group(0))
        return '"' + "".join(chr(int(x)) for x in nums if 0 < int(x) < 0x110000) + '"'

    n = re.sub(r"(?:chrw?\(\s*\d{1,5}\s*\)\s*[&+]?\s*)+", _chr, n, flags=re.IGNORECASE)
    n = re.sub(r"([\"'])\s*[&+]\s*\1", "", n)                      # "pow" & "ershell" -> "powershell"
    if ext != ".bat" and len(re.findall(r"%[0-9a-fA-F]{2}", n)) >= 10:
        n = urllib.parse.unquote(n, errors="replace")
    if ext in (".bat", ".venv"):
        if n.count("^") >= 10:
            n = re.sub(r"\^(.)", r"\1", n, flags=re.DOTALL)
        n = _expandir_bat(n)
    return n


def _como_texto(b):
    """Devolve o texto se os bytes forem majoritariamente legíveis, senão None."""
    if len(b) < 6:
        return None
    if b.count(b"\x00") > len(b) * 0.3:
        try:
            t = b.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    else:
        t = b.decode("latin-1")
    amostra = t[:5000]
    legiveis = sum(1 for ch in amostra if 32 <= ord(ch) < 127 or ch in "\r\n\t")
    return t if amostra and legiveis / len(amostra) >= 0.85 else None


def _tratar_bruto(bruto, origem, visoes, achados, prof):
    """Analisa bytes decodificados: executável? zip? compactado? texto?"""
    if bruto[:2] == b"MZ" and len(bruto) > 200:
        sha = hashlib.sha256(bruto).hexdigest()
        achados.append((4, f"{origem} decodifica para um EXECUTÁVEL Windows embutido (SHA-256 {sha[:16]}...)", "dropper"))
        return
    if bruto[:4] == b"PK\x03\x04":
        achados.append((3, f"{origem} decodifica para um arquivo ZIP embutido", "dropper"))
        return
    if prof < 3 and len(bruto) > 20:
        for descompactar in (gzip.decompress, lambda d: zlib.decompress(d, -15), zlib.decompress):
            try:
                novo = descompactar(bruto)
            except Exception:
                continue
            _tratar_bruto(novo, origem + " + descompactação", visoes, achados, prof + 1)
            return
    t = _como_texto(bruto)
    if t:
        visoes.append((origem, t))
        if prof < 3:
            _varrer_blobs(t, visoes, achados, prof + 1)


def _varrer_blobs(t, visoes, achados, prof):
    if prof > 3 or len(visoes) >= 40:
        return
    grande_avisado = False
    for blob in list(dict.fromkeys(RE_B64.findall(t)))[:60]:
        if len(blob) > 4_000_000:
            continue
        if len(blob) >= 3000 and not grande_avisado:
            achados.append((2, "Grande bloco de dados codificado em Base64", "ofusc"))
            grande_avisado = True
        try:
            bruto = base64.b64decode(blob + "=" * (-len(blob) % 4))
        except (binascii.Error, ValueError):
            continue
        _tratar_bruto(bruto, f"Base64 ({len(blob)} caracteres)", visoes, achados, prof)
    for hx in list(dict.fromkeys(RE_HEX.findall(t)))[:30]:
        try:
            bruto = bytes.fromhex(hx)
        except ValueError:
            continue
        _tratar_bruto(bruto, f"Hexadecimal ({len(hx)} caracteres)", visoes, achados, prof)


def desofuscar(texto, ext):
    """Devolve (visões, achados): textos revelados por desofuscação e indícios estruturais."""
    visoes, achados = [], []
    fontes = [texto]
    try:
        limpo = _normalizar(texto, ext)
        if limpo != texto and len(limpo) < 20_000_000:
            visoes.append(("Ofuscação simples removida", limpo))
            fontes.append(limpo)
        maior = max((len(l) for l in texto.splitlines()), default=0)
        if maior > 5000 and ext in EXTENSOES_TEXTO:
            achados.append((2, f"Linha extremamente longa ({maior} caracteres): código compactado/ofuscado", "ofusc"))
        for f in fontes:
            _varrer_blobs(f, visoes, achados, 0)
    except Exception as e:                      # nunca derruba a análise por causa da desofuscação
        achados.append((1, f"Falha parcial na desofuscação: {e}", ""))
    return visoes, achados


# ---------------------------- executáveis (PE) -------------------------------
_EMPACOTADORES = {"upx0": 2, "upx1": 2, "upx2": 2, ".upx0": 2, ".upx1": 2, ".themida": 3, ".winlice": 3,
                  ".vmp0": 3, ".vmp1": 3, ".vmp2": 3, ".aspack": 3, ".adata": 2, ".petite": 3,
                  ".nsp0": 3, ".nsp1": 3, ".nsp2": 3, ".mpress1": 3, ".mpress2": 3, ".enigma1": 3,
                  ".enigma2": 3, ".packed": 3, ".boom": 3}
_MAQUINAS = {0x14C: "x86 (32 bits)", 0x8664: "x64 (64 bits)", 0x1C0: "ARM", 0xAA64: "ARM64"}


def analisar_pe(c, t):
    """Análise estática do cabeçalho PE. c = bytes; t = strings do arquivo em minúsculas."""
    info, ind = [], []
    try:
        if len(c) < 0x100:
            ind.append((3, "Arquivo MZ pequeno demais para ser um executável válido", ""))
            return info, ind
        e_lfanew = struct.unpack_from("<I", c, 0x3C)[0]
        if e_lfanew + 24 > len(c) or c[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            ind.append((3, "Cabeçalho MZ sem estrutura PE válida (corrompido, falso ou truncado)", ""))
            return info, ind
        maquina, nsec, _ts, _p, _n, tam_opt, carac = struct.unpack_from("<HHIIIHH", c, e_lfanew + 4)
        opt = e_lfanew + 24
        pe64 = struct.unpack_from("<H", c, opt)[0] == 0x20B
        base_dd = opt + (112 if pe64 else 96)

        def diretorio(i):
            off = base_dd + 8 * i
            return struct.unpack_from("<II", c, off) if off + 8 <= len(c) else (0, 0)

        _, imp_tam = diretorio(1)
        _, cert_tam = diretorio(4)
        _, clr_tam = diretorio(14)
        dotnet = clr_tam > 0 or "_corexemain" in t

        info.append(f"  Arquitetura: {_MAQUINAS.get(maquina, hex(maquina))}")
        info.append("  Tipo: " + ("biblioteca DLL" if carac & 0x2000 else "programa executável"))
        info.append(f"  Plataforma .NET: {'sim' if dotnet else 'não'}")
        info.append("  Assinatura digital: " + ("presente (não validada aqui)" if cert_tam else "AUSENTE"))
        info.append("  Seções:")

        tab = opt + tam_opt
        fim_secoes = 0
        for i in range(min(nsec, 96)):
            o = tab + 40 * i
            if o + 40 > len(c):
                break
            nome = c[o:o + 8].rstrip(b"\x00").decode("latin-1")
            nome = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in nome)
            _vs, _va, rtam, rptr = struct.unpack_from("<IIII", c, o + 8)
            flags = struct.unpack_from("<I", c, o + 36)[0]
            fim_secoes = max(fim_secoes, rptr + rtam)
            ent = entropia(c[rptr:rptr + min(rtam, 1_000_000)]) if rptr < len(c) else 0.0
            alta = ent >= 7.2 and rtam >= 4096
            info.append(f"    {nome:<10} {rtam:>10} bytes   entropia {ent:.2f}" + ("   <-- ALTA" if alta else ""))
            if alta:
                if nome.lower() == ".rsrc":
                    ind.append((2, "Recursos (.rsrc) com entropia muito alta: possível payload criptografado escondido", "dropper"))
                else:
                    ind.append((3, f"Seção {nome} com entropia muito alta ({ent:.2f}): código empacotado/criptografado", "ofusc"))
            if flags & 0x20000000 and flags & 0x80000000:
                ind.append((2, f"Seção {nome} é gravável e executável (código automodificável)", "ofusc"))
            peso_emp = _EMPACOTADORES.get(nome.lower())
            if peso_emp:
                ind.append((peso_emp, f"Empacotador/protetor detectado pelo nome da seção ({nome})", "ofusc"))

        if imp_tam < 40 and not dotnet:
            ind.append((2, "Tabela de importação praticamente vazia (típico de executável empacotado)", "ofusc"))
        if cert_tam == 0:
            ind.append((1, "Executável sem assinatura digital", ""))
        sobra = len(c) - fim_secoes - cert_tam
        if fim_secoes and sobra > 100_000 and sobra > len(c) * 0.3:
            ind.append((1, f"Grande bloco de dados anexado após as seções ({sobra // 1024} KB)", ""))

        def achou(*nomes):
            return [n for n in nomes if n in t]

        inj = achou("virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection",
                    "queueuserapc", "setthreadcontext", "ntwritevirtualmemory", "rtlcreateuserthread",
                    "zwunmapviewofsection")
        if len(inj) >= 2:
            ind.append((4, "APIs de injeção de código em outro processo: " + ", ".join(inj), "inject"))
        elif inj:
            ind.append((1, "API sensível de manipulação de memória de outro processo: " + inj[0], ""))
        if (achou("setwindowshookex") and achou("getasynckeystate", "getkeyboardstate", "getrawinputdata")) \
                or ("getasynckeystate" in t and "getforegroundwindow" in t):
            ind.append((4, "Possível keylogger (hook/leitura de teclado)", "cred"))
        if "urldownloadtofile" in t:
            ind.append((3, "Baixa arquivos da internet (URLDownloadToFile)", "download"))
        if achou("internetopenurl", "internetreadfile", "winhttpopen", "httpsendrequest"):
            ind.append((1, "Faz acesso HTTP/HTTPS", "net"))
        if achou("winexec", "shellexecute", "createprocess"):
            ind.append((1, "Executa outros programas", "exec"))
        anti = achou("isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
                     "outputdebugstring", "vmware", "virtualbox", "vboxservice", "vboxguest", "qemu",
                     "sbiedll", "sandboxie", "wine_get_unix_file_name", "cuckoo", "ollydbg", "x64dbg", "wireshark")
        if len(anti) >= 3:
            ind.append((2, "Técnicas anti-debug / anti-VM: " + ", ".join(anti[:5]), "evasao"))
        if "adjusttokenprivileges" in t and "sedebugprivilege" in t:
            ind.append((3, "Pede privilégio de depuração (SeDebugPrivilege)", ""))
        cripto = achou("cryptencrypt", "bcryptencrypt", "cryptgenkey", "cryptimportkey", "cryptderivekey")
        notas = set(RE_RANSOM_TXT.findall(t))
        if cripto and len(notas) >= 2:
            ind.append((4, "Criptografia + textos de resgate: comportamento de ransomware", "ransom"))
        elif len(notas) >= 3:
            ind.append((3, "Textos típicos de nota de resgate (ransomware)", "ransom"))
        if achou("wsasocket") and "createprocess" in t and "cmd.exe" in t:
            ind.append((3, "Possível reverse shell (socket + cmd.exe + CreateProcess)", "c2"))
        if dotnet:
            if RE_OFUSCADOR_NET.search(t):
                ind.append((3, "Ofuscador .NET detectado", "ofusc"))
            if "assembly" in t and "load" in t and achou("frombase64string", "gzipstream", "rijndael", "tripledes"):
                ind.append((3, "Decodifica/descompacta e carrega código .NET em memória (loader)", "ofusc"))
        if "au3!ea06" in t or "this is a compiled autoit script" in t:
            ind.append((3, "AutoIt compilado (muito usado em malware)", "ofusc"))
        if achou("pyinstaller", "pyi-windows-runtime", "_meipass", "pyiboot01"):
            ind.append((1, "Empacotado com PyInstaller (Python)", ""))
    except (struct.error, IndexError, ValueError) as e:
        ind.append((1, f"Falha ao ler parte do cabeçalho PE: {e}", ""))
    return info, ind


# ---------------------------- análise principal ------------------------------
def ip_plausivel(ip, binario):
    """Em binários, ignora números de versão que parecem IP (1.0.0.0, 6.0.0.0...)."""
    if not binario:
        return True
    p = ip.split(".")
    return not (p[0] == "0" or (p[2] == "0" and p[3] == "0"))


def analisar_nao_pdf(caminho, conteudo, ext):
    """Analisa .exe, .htm, .vbs, .bat, .py, .lnk e .venv. Devolve (relatório, nível)."""
    linhas, extra = [], []
    total = len(conteudo)
    dados = conteudo[:LIMITE_ANALISE]
    tipo = tipo_real(dados)
    eh_mz = dados[:2] == b"MZ"
    binario = eh_mz or ext == ".lnk"
    nome = os.path.basename(caminho)

    # --- Identificação
    linhas.append("=== IDENTIFICAÇÃO DO ARQUIVO ===")
    linhas.append(f"  Tamanho: {total} bytes")
    linhas.append(f"  SHA-256: {hashlib.sha256(conteudo).hexdigest()}")
    linhas.append(f"  MD5: {hashlib.md5(conteudo).hexdigest()}")
    linhas.append(f"  Tipo real (pelo cabeçalho): {tipo or 'texto / formato não identificado'}")
    if total > LIMITE_ANALISE:
        linhas.append(f"  Obs.: arquivo grande, analisados apenas os primeiros {LIMITE_ANALISE // (1024 * 1024)} MB")

    # --- Extensão falsa / nome enganoso
    if ext != ".exe" and eh_mz:
        extra.append((4, f"O arquivo '{ext}' é, na verdade, um EXECUTÁVEL Windows (extensão falsa)", "dropper"))
    elif ext == ".exe" and not eh_mz:
        extra.append((3, "Extensão .exe, mas o conteúdo não é um executável Windows válido (extensão falsa?)", ""))
    elif ext in EXTENSOES_TEXTO and tipo in ("ZIP / Office / JAR", "documento Office antigo (OLE2)", "PDF", "RAR", "7-Zip"):
        extra.append((3, f"Extensão '{ext}', mas o conteúdo real é {tipo} (extensão falsa)", "dropper"))
    if RE_DUPLA_EXT.search(nome):
        extra.append((3, f"Nome com dupla extensão enganosa ({nome})", "oculto"))
    if "\u202e" in nome:
        extra.append((4, "Nome do arquivo usa o caractere RTL (U+202E) para disfarçar a extensão", "oculto"))

    # --- Leitura do conteúdo conforme o tipo
    info_pe, secao_strings = [], []
    if eh_mz:
        texto = strings_binario(dados)
        info_pe, ind_pe = analisar_pe(dados, texto.lower())
        extra += ind_pe
    elif ext == ".lnk":
        if not conteudo.startswith(b"L\x00\x00\x00"):
            extra.append((3, "Cabeçalho inválido: não parece um atalho .lnk real (extensão falsa?)", ""))
        if total > 100 * 1024:
            extra.append((3, f"Atalho muito grande ({total // 1024} KB): pode ter payload embutido", "dropper"))
        texto = strings_do_lnk(dados)
        secao_strings = [s[:200] for s in texto.splitlines()[:15]]
        if any(len(s) >= 300 for s in texto.splitlines()):
            extra.append((2, "Atalho com argumentos muito longos (comando escondido)", "ofusc"))
    else:
        texto, cod = decodificar_texto(dados)
        linhas.append(f"  Codificação do texto: {cod}")

    if info_pe:
        linhas += ["", "=== INFORMAÇÕES DO EXECUTÁVEL ==="] + info_pe
    if secao_strings:
        linhas += ["", "=== STRINGS DO ATALHO (destino/argumentos) ==="] + [f"  {s}" for s in secao_strings]

    # --- Desofuscação + regras
    visoes, achados_deof = desofuscar(texto, ext)
    extra += achados_deof
    corpus = texto if not visoes else texto + "\n" + "\n".join(v for _, v in visoes)

    regras = REGRAS_COMPILADAS.get(".exe" if eh_mz else ext, REGRAS_COMPILADAS["_globais"])
    achados = []
    for rx, desc, peso, tag in regras:
        m = rx.search(corpus)
        if m:
            trecho = re.sub(r"\s+", " ", m.group(0))[:70]
            apos = " (após desofuscar)" if m.start() >= len(texto) else ""
            achados.append((peso, desc + apos, tag, trecho))
    for peso, desc, tag in extra:
        achados.append((peso, desc, tag, ""))

    # --- Combinações (comportamento conjunto pesa mais que indícios isolados)
    tags = [a[2] for a in achados if a[2]]
    conj = set(tags)
    combos = []
    if {"download", "exec"} <= conj:
        combos.append((4, "COMBINAÇÃO: baixa e executa conteúdo (comportamento de downloader/dropper)", ""))
    if "ofusc" in conj and conj & {"exec", "download", "dropper"}:
        combos.append((3, "COMBINAÇÃO: código ofuscado que executa ou baixa algo", ""))
    if "persist" in conj and conj & {"download", "exec", "dropper"}:
        combos.append((2, "COMBINAÇÃO: instala persistência e executa/baixa algo", ""))
    if "cred" in conj and conj & {"exfil", "c2", "download"}:
        combos.append((3, "COMBINAÇÃO: acessa credenciais e tem canal para enviar dados", ""))
    if "redir" in conj and "cred" in conj:
        combos.append((2, "COMBINAÇÃO: formulário/credenciais com redirecionamento (phishing)", ""))
    if tags.count("ransom") >= 2:
        combos.append((3, "COMBINAÇÃO: vários sinais de ransomware", ""))
    for peso, desc, tag in combos:
        achados.append((peso, desc, tag, ""))

    pontos = sum(a[0] for a in achados)

    linhas.append("\n=== INDÍCIOS SUSPEITOS ===")
    if achados:
        for peso, desc, _tag, trecho in sorted(achados, key=lambda a: -a[0]):
            linhas.append(f"  [!] {desc}  (+{peso})")
            if trecho:
                linhas.append(f"      Trecho: {trecho}")
    else:
        linhas.append("  Nenhum padrão suspeito conhecido encontrado.")

    if visoes:
        linhas.append("\n=== CONTEÚDO DESOFUSCADO (o que estava escondido) ===")
        for rotulo, t in visoes[:8]:
            linhas.append(f"  [{rotulo}] " + re.sub(r"\s+", " ", t).strip()[:220])
        if len(visoes) > 8:
            linhas.append(f"  ... e mais {len(visoes) - 8} trecho(s) decodificado(s)")

    # --- Links e IPs
    urls = set(RE_URL.findall(corpus))
    suspeitos = links_com_ip(urls)
    ips = {ip: tp for ip, tp in extrair_ips(corpus).items() if ip_plausivel(ip, binario)}
    for _, ip_link, _ in suspeitos:
        ips.setdefault(ip_link, "pública")

    linhas.append("\n=== ENDEREÇOS IP ENCONTRADOS ===")
    if ips:
        for ip, tp in sorted(ips.items()):
            linhas.append(f"  - {ip}  ({tp})")
        pontos += min(sum(1 for tp in ips.values() if tp == "pública"), 3)
    else:
        linhas.append("  Nenhum IP encontrado.")

    linhas.append("\n=== LINKS ENCONTRADOS ===")
    exibir = sorted(u for u in urls if not (binario and any(c in u.lower() for c in URLS_COMUNS)))
    if exibir:
        for u in exibir[:40]:
            linhas.append(f"  - {u[:300]}")
        if len(exibir) > 40:
            linhas.append(f"  ... e mais {len(exibir) - 40} link(s)")
    else:
        linhas.append("  Nenhum link encontrado.")

    if suspeitos:
        linhas.append("\n=== ⚠ ALERTA: LINK REDIRECIONANDO PARA IP ===")
        for url, ip, motivo in suspeitos:
            linhas.append(f"  [!] O arquivo contém um link que redireciona para o IP {ip}")
            linhas.append(f"      Motivo: {motivo}")
            linhas.append(f"      Link completo: {url[:300]}")
        pontos += 4

    if pontos >= 6:
        nivel = "ALTO"
    elif pontos >= 3:
        nivel = "MÉDIO"
    else:
        nivel = "BAIXO"
    linhas.append(f"\n=== RISCO ESTIMADO: {nivel} (pontuação {pontos}) ===")
    linhas.append("Obs.: análise heurística; não substitui um antivírus. "
                  "Confira o SHA-256 acima no VirusTotal para confirmar.")
    return "\n".join(linhas), nivel


def analisar(caminho, conteudo):
    """Analisa o arquivo e devolve (relatório_texto, nível_de_risco)."""
    ext = os.path.splitext(caminho)[1].lower()
    if ext != ".pdf":                      # (v5) tudo que não é PDF usa o novo motor
        return analisar_nao_pdf(caminho, conteudo, ext)
    linhas = []
    pontos = 0

    alvo = conteudo  # bytes sobre os quais os padrões serão aplicados
    if ext == ".pdf":
        texto, links_anot = texto_do_pdf(conteudo, caminho)
    elif ext == ".lnk":
        texto, links_anot = strings_do_lnk(conteudo), set()
        alvo = texto.encode("utf-8", errors="ignore")
    else:
        texto, links_anot = conteudo.decode("utf-8", errors="replace"), set()

    # --- Padrões suspeitos por tipo
    linhas.append("=== INDÍCIOS SUSPEITOS ===")
    encontrou = False

    # Verificações específicas de .lnk
    if ext == ".lnk":
        if not conteudo.startswith(b"L\x00\x00\x00"):
            linhas.append("  [!] Cabeçalho inválido: não parece um atalho .lnk real (extensão falsa?)")
            pontos += 3
            encontrou = True
        if len(conteudo) > 100 * 1024:
            linhas.append(f"  [!] Atalho muito grande ({len(conteudo)//1024} KB): pode ter payload embutido")
            pontos += 3
            encontrou = True
        linhas.append("  Strings do atalho (destino/argumentos):")
        for s in texto.splitlines()[:15]:
            linhas.append(f"      {s[:200]}")

    for regex, descricao in PADROES.get(ext, []):
        if re.search(regex, alvo):
            linhas.append(f"  [!] {descricao}")
            pontos += 2
            encontrou = True
    if not encontrou:
        linhas.append("  Nenhum padrão suspeito conhecido encontrado.")

    # --- Links e IPs (calculados antes para unificar os resultados)
    urls = set(RE_URL.findall(texto)) | links_anot
    suspeitos = links_com_ip(urls)
    ips = extrair_ips(texto)
    for _, ip_link, _ in suspeitos:
        ips.setdefault(ip_link, "pública")

    # --- IPs
    linhas.append("\n=== ENDEREÇOS IP ENCONTRADOS ===")
    if ips:
        for ip, tipo in sorted(ips.items()):
            linhas.append(f"  - {ip}  ({tipo})")
            if tipo == "pública":
                pontos += 1
    else:
        linhas.append("  Nenhum IP encontrado.")

    # --- Links
    linhas.append("\n=== LINKS ENCONTRADOS ===")
    if urls:
        for u in sorted(urls):
            linhas.append(f"  - {u}")
    else:
        linhas.append("  Nenhum link encontrado.")

    # --- Links que apontam direto para IP
    if suspeitos:
        linhas.append("\n=== ⚠ ALERTA: LINK REDIRECIONANDO PARA IP ===")
        for url, ip, motivo in suspeitos:
            linhas.append(f"  [!] O arquivo contém um link que redireciona para o IP {ip}")
            linhas.append(f"      Motivo: {motivo}")
            linhas.append(f"      Link completo: {url}")
            # Garante que o IP apareça também na lista de IPs encontrados
            ips.setdefault(ip, "pública")
        pontos += 4

    # --- Veredito
    if pontos >= 6:
        nivel = "ALTO"
    elif pontos >= 3:
        nivel = "MÉDIO"
    else:
        nivel = "BAIXO"
    linhas.append(f"\n=== RISCO ESTIMADO: {nivel} (pontuação {pontos}) ===")
    linhas.append("Obs.: análise heurística; não substitui um antivírus. "
                  "Na dúvida, envie o arquivo ao VirusTotal.")
    return "\n".join(linhas), nivel


# ----------------------------------------------------------------------------
# Interface
# ----------------------------------------------------------------------------
def selecionar_arquivo():
    global arquivo_selecionado, conteudo_arquivo

    caminho = filedialog.askopenfilename(
        title="Selecione um arquivo",
        filetypes=[
            ("Arquivos permitidos", "*.pdf *.venv *.vbs *.bat *.htm *.lnk *.py *.exe"),
            ("PDF", "*.pdf"), ("VENV", "*.venv"), ("VBS", "*.vbs"),
            ("BAT", "*.bat"), ("HTM", "*.htm"), ("LNK", "*.lnk"), ("PY", "*.py"), ("EXE", "*.exe"),
        ],
    )
    if not caminho:
        return

    ext = os.path.splitext(caminho)[1].lower()
    if ext not in EXTENSOES_PERMITIDAS:
        messagebox.showerror(
            f"{NOME_APP} - Extensão não permitida",
            f"O arquivo '{os.path.basename(caminho)}' ({ext or 'sem extensão'}) foi recusado.\n\n"
            f"Somente são aceitos: {', '.join(EXTENSOES_PERMITIDAS)}",
        )
        return

    try:
        with open(caminho, "rb") as f:
            conteudo = f.read()
    except OSError as e:
        messagebox.showerror(NOME_APP, f"Não foi possível ler o arquivo:\n{e}")
        return

    # Armazena nas variáveis
    arquivo_selecionado = caminho
    conteudo_arquivo = conteudo

    lbl_arquivo.config(text=f"Arquivo: {caminho}  ({len(conteudo)} bytes)")
    relatorio, nivel = analisar(caminho, conteudo)

    saida.config(state="normal")
    saida.delete("1.0", tk.END)
    saida.insert(tk.END, relatorio)
    saida.config(state="disabled")

    cores = {"ALTO": "#ff5c5c", "MÉDIO": "#f9b520", "BAIXO": "#2be08a"}
    lbl_risco.config(text=f"Risco estimado: {nivel}", fg=cores[nivel])


# --- Paleta de cores (verde e amarelo) + toques futuristas ----------------------
FUNDO = "#06120c"          # fundo principal (verde quase preto)
PAINEL = "#0b2016"         # cartões
BORDA = "#14523a"          # bordas discretas
VERDE_ESCURO = "#05542c"   # verde da logo
VERDE_NEON = "#2be08a"     # destaque neon
AMARELO = "#f9b520"        # amarelo da logo
TEXTO = "#c9f5dc"
TEXTO_SUAVE = "#6fa387"
VERMELHO = "#ff5c5c"
FONTE_TITULO = ("Segoe UI", 22, "bold")
FONTE_SECAO = ("Consolas", 9, "bold")
FONTE_MONO = ("Consolas", 10)


def cor_gradiente(t, paradas):
    """Cor interpolada (0..1) entre uma lista de cores hexadecimais."""
    n = len(paradas) - 1
    i = min(int(t * n), n - 1)
    f = t * n - i
    a = [int(paradas[i][k:k + 2], 16) for k in (1, 3, 5)]
    b = [int(paradas[i + 1][k:k + 2], 16) for k in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(int(a[j] + (b[j] - a[j]) * f) for j in range(3))


class SaidaFuturista(tk.Text):
    """Área de relatório com cores automáticas (mesma interface de insert/delete/config)."""

    def __init__(self, pai, **kw):
        super().__init__(
            pai, wrap="word", font=FONTE_MONO, bg="#040d08", fg=TEXTO,
            insertbackground=VERDE_NEON, selectbackground=VERDE_ESCURO,
            selectforeground="#ffffff", relief="flat", bd=0, highlightthickness=0,
            padx=14, pady=12, spacing1=2, spacing3=2, state="disabled", **kw)
        self.tag_configure("titulo", foreground=AMARELO, font=("Consolas", 10, "bold"))
        self.tag_configure("alerta", foreground=VERMELHO, font=("Consolas", 10, "bold"))
        self.tag_configure("detalhe", foreground=TEXTO_SUAVE)
        self.tag_configure("risco_alto", foreground=VERMELHO, font=("Consolas", 11, "bold"))
        self.tag_configure("risco_medio", foreground=AMARELO, font=("Consolas", 11, "bold"))
        self.tag_configure("risco_baixo", foreground=VERDE_NEON, font=("Consolas", 11, "bold"))

    def insert(self, index, chars, *args):
        super().insert(index, chars, *args)
        self._colorir()

    def _colorir(self):
        for tag in self.tag_names():
            if tag != "sel":
                self.tag_remove(tag, "1.0", "end")
        total = int(self.index("end-1c").split(".")[0])
        for n in range(1, total + 1):
            linha = self.get(f"{n}.0", f"{n}.end")
            s = linha.strip()
            tag = None
            if "RISCO ESTIMADO" in s:
                tag = ("risco_alto" if "ALTO" in s else "risco_medio" if "MÉDIO" in s else "risco_baixo")
            elif s.startswith("===") and "ALERTA" in s:
                tag = "alerta"
            elif s.startswith("==="):
                tag = "titulo"
            elif s.startswith("[!]"):
                tag = "alerta"
            elif s.startswith(("Motivo:", "Link completo:", "Obs.:", "Trecho:")):
                tag = "detalhe"
            if tag:
                self.tag_add(tag, f"{n}.0", f"{n}.end")


def cartao(pai, titulo):
    """Cartão escuro com borda fina e título em estilo HUD."""
    moldura = tk.Frame(pai, bg=PAINEL, highlightbackground=BORDA, highlightthickness=1)
    tk.Label(moldura, text="// " + titulo, bg=PAINEL, fg=VERDE_NEON,
             font=FONTE_SECAO).pack(anchor="w", padx=12, pady=(8, 0))
    return moldura


janela = tk.Tk()
janela.title(NOME_APP)
janela.geometry("900x760")
janela.minsize(780, 640)
janela.configure(bg=FUNDO)


# Estilo da barra de rolagem
estilo = ttk.Style(janela)
estilo.theme_use("clam")
estilo.configure("Neon.Vertical.TScrollbar", background=VERDE_ESCURO, troughcolor="#040d08",
                 bordercolor="#040d08", arrowcolor=VERDE_NEON, lightcolor=VERDE_ESCURO,
                 darkcolor=VERDE_ESCURO, relief="flat")
estilo.map("Neon.Vertical.TScrollbar", background=[("active", VERDE_NEON)])

# ----- Cabeçalho + linha de gradiente -----
cabecalho = tk.Frame(janela, bg=COR_FUNDO)
cabecalho.pack(fill="x")
bloco_titulo = tk.Frame(cabecalho, bg=COR_FUNDO)
bloco_titulo.pack(side="left", padx=22, pady=10)
tk.Label(bloco_titulo, text="VALIDADOR DE ARQUIVOS", bg=COR_FUNDO, fg=VERDE_ESCURO,
         font=FONTE_TITULO).pack(anchor="w")
tk.Label(bloco_titulo, text="ANÁLISE ESTÁTICA DE ARQUIVOS  ·  SOMENTE LEITURA",
         bg=COR_FUNDO, fg="#5b7f6b", font=("Consolas", 9, "bold")).pack(anchor="w")

faixa = tk.Canvas(janela, height=4, bg=FUNDO, highlightthickness=0)
faixa.pack(fill="x")


def desenhar_gradiente(_evento=None):
    faixa.delete("all")
    w = max(faixa.winfo_width(), 2)
    for x in range(0, w, 2):
        cor = cor_gradiente(x / (w - 1), [VERDE_ESCURO, VERDE_NEON, AMARELO])
        faixa.create_line(x, 0, x, 4, fill=cor, width=2)


faixa.bind("<Configure>", desenhar_gradiente)

# ----- Barra de status (rodapé) -----
barra_status = tk.Frame(janela, bg="#040d08")
barra_status.pack(side="bottom", fill="x")
lbl_ponto = tk.Label(barra_status, text="●", bg="#040d08", fg=VERDE_NEON, font=("Consolas", 10))
lbl_ponto.pack(side="left", padx=(14, 6), pady=6)
tk.Label(barra_status, text="SISTEMA PRONTO  ·  análise estática: nenhum arquivo é executado",
         bg="#040d08", fg=TEXTO_SUAVE, font=("Consolas", 9)).pack(side="left")
tk.Label(barra_status, text="// VALIDADOR", bg="#040d08", fg=BORDA,
         font=("Consolas", 9, "bold")).pack(side="right", padx=14)

_pulso = {"ligado": True}


def pulsar():
    lbl_ponto.config(fg=VERDE_NEON if _pulso["ligado"] else "#145c3a")
    _pulso["ligado"] = not _pulso["ligado"]
    janela.after(700, pulsar)


pulsar()

# ----- Corpo -----
corpo = tk.Frame(janela, bg=FUNDO)
corpo.pack(fill="both", expand=True, padx=22, pady=(16, 12))

# Aviso sempre visível sobre extensões aceitas
aviso = tk.Frame(corpo, bg="#1a1405", highlightbackground=AMARELO, highlightthickness=1)
aviso.pack(fill="x")
tk.Label(
    aviso,
    text="⚠ ATENÇÃO: só são aceitos arquivos com as extensões: "
         + ", ".join(EXTENSOES_PERMITIDAS),
    bg="#1a1405", fg=AMARELO, font=("Segoe UI", 10, "bold"), pady=9, padx=12,
    wraplength=820, justify="left",
).pack(anchor="w")

botao = tk.Button(
    corpo, text="▸  SELECIONAR ARQUIVO", command=selecionar_arquivo,
    font=("Segoe UI", 11, "bold"), bg=AMARELO, fg="#1b1400",
    activebackground="#ffcb4d", activeforeground="#1b1400",
    relief="flat", bd=0, padx=28, pady=10, cursor="hand2",
)
botao.pack(pady=16)
botao.bind("<Enter>", lambda _e: botao.config(bg="#ffcb4d"))
botao.bind("<Leave>", lambda _e: botao.config(bg=AMARELO))

# Cartões: arquivo selecionado + nível de risco
linha_cartoes = tk.Frame(corpo, bg=FUNDO)
linha_cartoes.pack(fill="x")
linha_cartoes.columnconfigure(0, weight=3, uniform="c")
linha_cartoes.columnconfigure(1, weight=2, uniform="c")

cartao_arquivo = cartao(linha_cartoes, "ARQUIVO SELECIONADO")
cartao_arquivo.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
lbl_arquivo = tk.Label(cartao_arquivo, text="Nenhum arquivo selecionado", anchor="w",
                       bg=PAINEL, fg=TEXTO, font=("Consolas", 9), justify="left", wraplength=480)
lbl_arquivo.pack(fill="x", padx=12, pady=(4, 10))
cartao_arquivo.bind("<Configure>", lambda e: lbl_arquivo.config(wraplength=max(e.width - 30, 100)))

cartao_risco = cartao(linha_cartoes, "NÍVEL DE RISCO")
cartao_risco.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
lbl_risco = tk.Label(cartao_risco, text="— aguardando análise —", anchor="w",
                     bg=PAINEL, fg=TEXTO_SUAVE, font=("Segoe UI", 12, "bold"))
lbl_risco.pack(fill="x", padx=12, pady=(4, 10))

# Relatório
tk.Label(corpo, text="// RELATÓRIO DE ANÁLISE", bg=FUNDO, fg=VERDE_NEON,
         font=FONTE_SECAO).pack(anchor="w", pady=(16, 4))
painel_saida = tk.Frame(corpo, bg="#040d08", highlightbackground="#1f8f5a", highlightthickness=1)
painel_saida.pack(fill="both", expand=True)
rolagem = ttk.Scrollbar(painel_saida, orient="vertical", style="Neon.Vertical.TScrollbar")
rolagem.pack(side="right", fill="y")
saida = SaidaFuturista(painel_saida, yscrollcommand=rolagem.set)
saida.pack(side="left", fill="both", expand=True)
rolagem.config(command=saida.yview)

if PdfReader is None:
    messagebox.showinfo(
        NOME_APP,
        "A biblioteca 'pypdf' não está instalada.\n"
        "A leitura de PDF será mais limitada.\n\nInstale com: pip install pypdf",
    )

janela.mainloop()