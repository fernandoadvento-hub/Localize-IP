#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
┌─────────────────────────────────────────────────────────────┐
│  GeoPhone v1.0 — OSINT de endereço IP e número de telefone  │
│  Uso autorizado: pentest, reconhecimento e OSINT            │
│  Compatível: Linux e Termux (Android)                       │
└─────────────────────────────────────────────────────────────┘

Funcionalidades:
  [1] Geolocalização de IP  -> ip-api.com (grátis, sem chave)
  [2] Validação do número   -> libphonenumber (offline) + numverify/AbstractAPI (opcional)
  [3] Operadora do número   -> dados de operadora da libphonenumber + API (se configurada)
"""

import sys
import re
import json
import socket
import argparse
import ipaddress

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

try:
    import requests
except ImportError:
    sys.exit("[-] Dependência 'requests' ausente.\n    Instale: pip install requests")

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone as pn_tz
except ImportError:
    sys.exit("[-] Dependência 'phonenumbers' ausente.\n    Instale: pip install phonenumbers")

# ────────────────────────── Cores / estilo ──────────────────────────
if sys.platform.startswith("win"):
    GREEN = YELLOW = RED = CYAN = BOLD = RESET = ""
else:
    GREEN, YELLOW, RED = "\033[92m", "\033[93m", "\033[91m"
    CYAN, BOLD, RESET = "\033[96m", "\033[1m", "\033[0m"

OK   = f"{GREEN}[+]{RESET}"
WARN = f"{YELLOW}[!]{RESET}"
ERR  = f"{RED}[-]{RESET}"

BANNER = f"""
{CYAN}{BOLD}
   ▄████  ███████ ██████  ██████   ██████  ██   ██ ██████  ███    ██ ███████
  ██      ██      ██   ██ ██   ██ ██    ██ ██   ██ ██   ██ ████   ██ ██
  ██  ███ █████   ██████  ██   ██ ██    ██ ██   ██ ██████  ██ ██  ██ █████
  ██   ██ ██      ██  ██  ██   ██ ██    ██ ██   ██ ██   ██ ██  ██ ██ ██
   ██████ ███████ ██  ██  ██████   ██████  ██████  ██   ██ ██   ████ ███████
{RESET}
{CYAN}GeoPhone v1.0 — Geolocalização de IP + Status/Operadora de número{RESET}
{CYAN}Linux & Termux | OSINT / pentest autorizado{RESET}
"""

# ─────────────────────────── helpers gerais ───────────────────────────

def http_get(url, params=None, timeout=15):
    """GET com tratamento de erro padronizado."""
    try:
        r = requests.get(url, params=params, timeout=timeout)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.Timeout:
        sys.exit(f"{ERR} Timeout ao consultar {url}")
    except requests.exceptions.RequestException as e:
        sys.exit(f"{ERR} Falha de rede ao consultar {url}: {e}")
    except ValueError:
        sys.exit(f"{ERR} Resposta inesperada (não-JSON) de {url}")


def get_public_ip():
    """Descobre o IP público da própria máquina."""
    try:
        return requests.get("https://api.ipify.org", timeout=10).text.strip()
    except Exception:
        try:
            d = http_get("http://ip-api.com/json/", params={"fields": "query"})
            return d.get("query")
        except SystemExit:
            return None


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
    except ValueError:
        return False


def resolve(host):
    """Resolve domínio para IP (aceita IP direto também)."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        sys.exit(f"{ERR} Não foi possível resolver o host: {host}")

# ─────────────────────────── 1) Geolocalização de IP ───────────────────────────

def ip_lookup(ip):
    """Consulta ip-api.com (grátis, sem chave, até 45 req/min)."""
    if is_private(ip):
        print(f"\n{WARN} {ip} é endereço privado/reservado — sem geolocalização pública.")
        return
    url = f"http://ip-api.com/json/{ip}"
    params = {
        "fields": "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query",
        "lang": "pt-BR",
    }
    d = http_get(url, params=params)
    if d.get("status") != "success":
        sys.exit(f"{ERR} ip-api: {d.get('message', 'erro desconhecido')}")

    print(f"\n{BOLD}── Geolocalização do IP: {CYAN}{d['query']}{RESET} {BOLD}──{RESET}")
    print(f"{OK} País            : {d.get('country')} ({d.get('countryCode')})")
    print(f"{OK} Estado/Região   : {d.get('regionName')}")
    print(f"{OK} Cidade          : {d.get('city') or '—'}  CEP: {d.get('zip') or '—'}")
    print(f"{OK} Coordenadas     : {d.get('lat')}, {d.get('lon')}")
    print(f"    Mapa           : https://www.google.com/maps?q={d.get('lat')},{d.get('lon')}")
    print(f"{OK} Fuso horário    : {d.get('timezone')}")
    print(f"{OK} ISP             : {d.get('isp')}")
    print(f"{OK} Organização     : {d.get('org')}")
    print(f"{OK} ASN             : {d.get('as')} ({d.get('asname')})")
    print(f"{OK} DNS reverso     : {d.get('reverse') or '—'}")
    print(f"{WARN} Flags          : mobile={d.get('mobile')} proxy={d.get('proxy')} hosting={d.get('hosting')}")

# ─────────────────────────── 2) Validação/Operadora (offline) ───────────────────────────

TIPO_NUMERO = {
    phonenumbers.PhoneNumberType.FIXED_LINE: "Linha fixa",
    phonenumbers.PhoneNumberType.MOBILE: "Celular",
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixo ou Celular",
    phonenumbers.PhoneNumberType.TOLL_FREE: "Gratuito (0800)",
    phonenumbers.PhoneNumberType.PREMIUM_RATE: "Tarifa premium (0900)",
    phonenumbers.PhoneNumberType.SHARED_COST: "Custo compartilhado",
    phonenumbers.PhoneNumberType.VOIP: "VoIP",
    phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Número pessoal",
    phonenumbers.PhoneNumberType.PAGER: "Pager",
    phonenumbers.PhoneNumberType.UAN: "UAN",
    phonenumbers.PhoneNumberType.VOICEMAIL: "Correio de voz",
    phonenumbers.PhoneNumberType.UNKNOWN: "Desconhecido",
}


def phone_offline(num, region="BR"):
    """Validação e operadora via libphonenumber (100% offline)."""
    try:
        n = phonenumbers.parse(num, region)
    except phonenumbers.NumberParseException as e:
        sys.exit(f"{ERR} Número inválido: {e}")

    possivel = phonenumbers.is_possible_number(n)
    valido   = phonenumbers.is_valid_number(n)
    operadora = (carrier.name_for_number(n, "pt")
                 or carrier.name_for_number(n, "en")
                 or "Não identificada (dados offline indisponíveis p/ este range)")
    local = (geocoder.description_for_number(n, "pt")
             or geocoder.description_for_number(n, "en")
             or "—")
    fuso = ", ".join(pn_tz.time_zones_for_number(n)) or "—"

    print(f"\n{BOLD}── Análise do número: {CYAN}{num}{RESET} {BOLD}──{RESET}")
    print(f"{OK} Formato internacional : {phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}")
    print(f"{OK} Formato nacional      : {phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL)}")
    print(f"{OK} E.164                 : {phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)}")
    print(f"{OK} País (código {n.country_code})         : {local}")
    print(f"{OK} Tipo de linha         : {TIPO_NUMERO.get(phonenumbers.number_type(n), 'Desconhecido')}")
    print(f"{OK} Fuso horário          : {fuso}")
    print(f"{OK} Operadora             : {operadora}")

    if valido:
        print(f"{OK} Status (offline)      : {GREEN}Número VÁLIDO — atribuído a um range ativo{RESET}")
    elif possivel:
        print(f"{WARN} Status (offline)      : número POSSÍVEL, mas fora de range ativo conhecido")
    else:
        print(f"{ERR} Status (offline)      : número INVÁLIDO (formato/range inexistente)")

    if not valido:
        print(f"\n{WARN} A validação offline usa a base da libphonenumber (atualize com: pip install -U phonenumbers)")
    return n

# ─────────────────────────── 3) Status "ativo" via API gratuita ───────────────────────────

def numverify_check(num, key):
    """numverify (apilayer) — chave grátis: https://numverify.com (250 req/mês)."""
    d = http_get("http://apilayer.net/api/validate",
                 params={"access_key": key, "number": num, "format": 1})
    if d.get("valid") is None and "error" in d:
        sys.exit(f"{ERR} numverify: {d['error'].get('info', 'erro na chave')}")
    print(f"\n{BOLD}── Status ativo (numverify) ──{RESET}")
    print(f"{OK} Válido/Ativo    : {'SIM' if d.get('valid') else 'NÃO'}")
    print(f"{OK} Tipo de linha   : {d.get('line_type') or '—'}")
    print(f"{OK} Operadora       : {d.get('carrier') or '—'}")
    print(f"{OK} Localização     : {d.get('location') or '—'} ({d.get('country_name')})")


def abstract_check(num, key):
    """AbstractAPI Phone Validation — chave grátis: https://www.abstractapi.com"""
    d = http_get("https://phonevalidation.abstractapi.com/v1/",
                 params={"api_key": key, "phone": num})
    if d.get("valid") is None:
        sys.exit(f"{ERR} AbstractAPI: erro na requisição — verifique a chave")
    print(f"\n{BOLD}── Status ativo (AbstractAPI) ──{RESET}")
    print(f"{OK} Válido/Ativo    : {'SIM' if d.get('valid') else 'NÃO'}")
    print(f"{OK} Tipo de linha   : {d.get('line_type') or '—'}")
    print(f"{OK} Operadora       : {d.get('carrier', {}).get('name') or '—'}")
    print(f"{OK} Localização     : {d.get('country', {}).get('name')} / {d.get('location') or '—'}")


def phone_flow(phone, api_key=None, api="numverify", region="BR"):
    """Executa toda a análise de um número."""
    phone_offline(phone, region)
    if api_key:
        if api == "numverify":
            numverify_check(phone, api_key)
        else:
            abstract_check(phone, api_key)
    else:
        print(f"\n{WARN} Para checagem de status via operadora (mais precisa), obtenha uma chave grátis:")
        print(f"    numverify : https://numverify.com  →  python3 geophone.py --phone {phone} --apikey SUA_CHAVE")
        print(f"    (HLR lookup real, padrão ouro, é pago — ex.: hlrlookup.com)")

# ─────────────────────────── modo arquivo (lote) ───────────────────────────

def processar_arquivo(path, api_key, api, region):
    with open(path, "r", encoding="utf-8") as f:
        linhas = f.readlines()
    for linha in linhas:
        alvo = linha.strip()
        if not alvo or alvo.startswith("#"):
            continue
        digitos = re.sub(r"\D", "", alvo)
        if alvo.startswith("+") or (8 <= len(digitos) <= 15 and not re.search(r"[a-zA-Z]", alvo)):
            print(f"\n{YELLOW}════════════ NÚMERO: {alvo} ════════════{RESET}")
            phone_flow(alvo, api_key, api, region)
        else:
            print(f"\n{YELLOW}════════════ IP/HOST: {alvo} ════════════{RESET}")
            ip_lookup(resolve(alvo))

# ─────────────────────────── main ───────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="GeoPhone — Geolocalização de IP + status/operadora de telefone (Linux/Termux)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exemplos:\n"
               "  python3 geophone.py --ip 8.8.8.8\n"
               "  python3 geophone.py --ip exemplo.com.br\n"
               "  python3 geophone.py --phone +5511999999999\n"
               "  python3 geophone.py --phone 11999999999 --region BR\n"
               "  python3 geophone.py --phone +5511999999999 --apikey SUA_CHAVE\n"
               "  python3 geophone.py --phone +5511999999999 --apikey SUA_CHAVE --api abstract\n"
               "  python3 geophone.py --file alvos.txt --apikey SUA_CHAVE\n"
               "  python3 geophone.py (sem args: mostra IP público)")
    parser.add_argument("--ip", help="Endereço IP ou domínio a geolocalizar")
    parser.add_argument("--phone", help="Número de telefone (use +55... para internacional)")
    parser.add_argument("--region", default="BR", help="Região padrão p/ números sem código do país (default: BR)")
    parser.add_argument("--file", help="Arquivo com alvos (IP/domínio/número por linha)")
    parser.add_argument("--apikey", help="Chave da API de validação (numverify ou AbstractAPI)")
    parser.add_argument("--api", choices=["numverify", "abstract"], default="numverify",
                        help="Provedor da API de validação (default: numverify)")
    args = parser.parse_args()

    print(BANNER)

    if args.file:
        processar_arquivo(args.file, args.apikey, args.api, args.region)
        return

    if args.ip:
        ip_lookup(resolve(args.ip))
    if args.phone:
        phone_flow(args.phone, args.apikey, args.api, args.region)
    if not args.ip and not args.phone:
        pub = get_public_ip()
        if pub:
            print(f"{OK} Seu IP público: {CYAN}{pub}{RESET}")
            ip_lookup(pub)
        else:
            print(f"{WARN} Não foi possível obter o IP público (sem internet?).")

    print(f"\n{CYAN}── Análise concluída ──{RESET}")

if __name__ == "__main__":
    main()