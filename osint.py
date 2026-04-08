import argparse
import dns.resolver
import whois
import datetime
import requests

parser = argparse.ArgumentParser()
parser.add_argument("--domain", required=True)
args = parser.parse_args()

w = whois.whois(args.domain)
raw_creation = w.creation_date
creation = (raw_creation[0] if isinstance(raw_creation, list) else raw_creation).strftime("%Y-%m-%d")

raw_expiration = w.expiration_date
expiration = (raw_expiration[0] if isinstance(raw_expiration, list) else raw_expiration).strftime("%Y-%m-%d")

try:
    r = requests.get(f"https://crt.sh/?q=%.{args.domain}&output=json", timeout=120)    
    subdomains = set()
    if r.status_code == 200 and r.text.strip():
        for entry in r.json():
            for domain in entry['name_value'].split('\n'):
                subdomains.add(domain)
    else:
        print("crt.sh n'a pas retourné de données valides")
except requests.exceptions.ReadTimeout:
    print("crt.sh timeout")
    subdomains = set()

for sub in sorted(subdomains):
    print(f"  {sub}")

for record_type in ['A', 'MX', 'TXT', 'NS']:
    try:
        answers = dns.resolver.resolve(args.domain, record_type)
        print(f"\n{record_type} Records:")
        for rdata in answers:
            print(f"  {rdata.to_text()}")
    except dns.resolver.NoAnswer:
        print(f"\nNo {record_type} record found.")
    except dns.resolver.NXDOMAIN:
        print(f"\nDomain does not exist.")
    except dns.exception.Timeout:
        print(f"\nDNS query timed out.")

print(f"Creation Date : {creation}")
print(f"Expiration Date : {expiration}")
print(f"Registrar : {w.registrar}")
print(f"Name Servers : {w.name_servers}")
print(f"\n{len(subdomains)} subdomains found")
with open(f"rapport_{args.domain}_{datetime.date.today()}.md", "w", encoding="utf-8") as f:
    f.write("# Rapport OSINT\n\n")
    f.write(f"**Domaine :** {args.domain}\n")
    f.write(f"**Date de création :** {creation}\n")
    f.write(f"**Date d'expiration :** {expiration}\n")
    f.write(f"**Registrar :** {w.registrar}\n")
    f.write(f"**Name Servers :** {', '.join(w.name_servers)}\n")
    f.write(f"**Subdomains ({len(subdomains)}) :**\n")
    for sub in sorted(subdomains):
        f.write(f"- {sub}\n")
    f.write("\n## DNS Records\n")
    for record_type in ['A', 'MX', 'TXT', 'NS']:
        try:
            answers = dns.resolver.resolve(args.domain, record_type)
            f.write(f"### {record_type} Records:\n")
            for rdata in answers:
                f.write(f"- {rdata.to_text()}\n")
        except dns.resolver.NoAnswer:
            f.write(f"### No {record_type} record found.\n")
        except dns.resolver.NXDOMAIN:
            f.write(f"### Domain does not exist.\n")
        except dns.exception.Timeout:
            f.write(f"### DNS query timed out.\n")