# Validador de Arquivos — Análise Estática de Arquivos Suspeitos

Aplicativo em **Python** (interface Tkinter) para triagem de arquivos suspeitos, como anexos de phishing, **sem executá-los**. Lê o conteúdo, desfaz ofuscações comuns, aplica regras com peso e devolve um relatório com nível de risco estimado.

## Tipos suportados

`.pdf` · `.exe` · `.vbs` · `.bat` · `.htm` · `.lnk` · `.py`

## O que ele detecta

- **Extensão falsa:** identifica o tipo real pelo cabeçalho (ex.: um `.htm` que é na verdade um executável), dupla extensão (`fatura.pdf.exe`) e o caractere RTLO.
- **Desofuscação:** Base64, hexadecimal, `Chr()` encadeado, `fromCharCode`, escapes, entidades HTML, variáveis de `.bat` e conteúdo compactado (gzip/zlib). Também mostra o que estava escondido.
- **Regras com peso e combinações:** "baixa + executa" (downloader), "ofuscação + execução", persistência, roubo de credenciais, exfiltração por webhook, sinais de ransomware e técnicas como ClickFix e HTML smuggling.
- **PDF:** JavaScript embutido, ações automáticas (`/OpenAction`, `/Launch`), arquivos embutidos, além de extração de links e IPs, com alerta para links que apontam direto para um IP.
- **Executáveis (PE):** arquitetura, .NET, assinatura digital, entropia por seção, empacotadores (UPX, Themida, VMProtect…), APIs de injeção, keylogger e anti-debug/anti-VM.
- **Indicadores:** SHA-256 e MD5 para consulta no VirusTotal, IPs públicos e privados e links encontrados.

## Como usar

```bash
pip install -r requirements.txt   # opcional: melhora a leitura de PDFs
python validador_arquivos.py
```

Clique em **Selecionar arquivo** e leia o relatório.

## Aviso

Análise heurística: não substitui um antivírus nem análise dinâmica em sandbox. Use para triagem e confirme pelo hash em fontes de inteligência.

## Licença

MIT
