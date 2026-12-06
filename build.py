#!/usr/bin/env python3
"""Baut aus MetaMask eth-phishing-detect und ScamSniffer eine DNS-Sperrliste im Adblock-Format
(fuer FRITZ!Box, AdGuard Home, Pi-hole). Quellen:
  MetaMask:    https://github.com/MetaMask/eth-phishing-detect (DBAD-Lizenz)
  ScamSniffer: https://github.com/scamsniffer/scam-database (GPL-3.0)"""
import json, re, sys, urllib.request, datetime
MM = "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json"
SS = "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json"
# Niemals ganze Plattformen sperren, nur Subdomains darauf
PROTECT = {"google.com","youtube.com","github.com","github.io","gitlab.io","vercel.app","netlify.app","pages.dev",
 "web.app","firebaseapp.com","herokuapp.com","webflow.io","wixsite.com","weebly.com","blogspot.com","medium.com",
 "notion.site","gitbook.io","framer.app","framer.website","replit.app","glitch.me","azurewebsites.net","amazonaws.com",
 "cloudfront.net","workers.dev","r2.dev","ipfs.io","dweb.link","fleek.co","on-fleek.app","4everland.app","surge.sh",
 "render.com","onrender.com","fly.dev","deno.dev","sites.google.com","docs.google.com","forms.gle","t.me","telegram.org",
 "discord.com","discord.gg","x.com","twitter.com","linktr.ee","bit.ly","tinyurl.com","metamask.io","opensea.io",
 "uniswap.org","coinbase.com","binance.com","ethereum.org","apple.com","microsoft.com","cloudflare.com","wordpress.com"}
VALID = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
def get(u): return json.loads(urllib.request.urlopen(u, timeout=120).read())
def norm(d):
    d = d.strip().lower().rstrip(".")
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0]
    if d.startswith("*."): d = d[2:]
    if d.startswith("www."): d = d[4:]
    return d
mm = get(MM); ss = get(SS)
allow = {norm(x) for x in mm.get("whitelist", []) + mm.get("allowlist", [])}
src = {norm(x) for x in mm.get("blacklist", []) + mm.get("blocklist", [])} | {norm(x) for x in (ss if isinstance(ss, list) else ss.get("domains", []))}
def bad(d):
    if not VALID.match(d) or d in PROTECT: return True
    p = d.split(".")
    parents = {".".join(p[i:]) for i in range(len(p))}
    return bool(parents & allow and d in allow)  # exakt erlaubte Domains raus
out = sorted(d for d in src if not bad(d) and d not in allow)
# Subdomains entfernen, wenn die Elterndomain schon gesperrt ist (spart Eintraege)
s = set(out)
out = [d for d in out if not any(".".join(d.split(".")[i:]) in s for i in range(1, len(d.split("."))-1))]
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
with open(sys.argv[1] if len(sys.argv) > 1 else "crypto-scam.txt", "w") as f:
    f.write(f"[Adblock Plus]\n! Title: Krypto-Scam (MetaMask + ScamSniffer)\n! Updated: {now}\n! Entries: {len(out)}\n"
            "! Sources: MetaMask eth-phishing-detect (DBAD), ScamSniffer scam-database (GPL-3.0)\n")
    f.writelines(f"||{d}^\n" for d in out)
print(len(src), "Quelle ->", len(out), "Eintraege")
