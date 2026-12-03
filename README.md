# strumentiweb

Strumenti web per sistemisti:

![Controllo posta di google.com](docs/screenshot.png)

- **DNS**: ricerca record (con confronto tra resolver), zona e DNSSEC (delega, server
  autoritativi, seriali SOA, AXFR aperto, catena DNSSEC), propagazione su ~15 resolver
  pubblici, whois via RDAP per domini, IP e ASN.
- **Posta**: controllo di un dominio (MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI,
  blacklist degli MX, test STARTTLS), blacklist DNSBL di IP e domini, analisi degli
  header di un messaggio, generatore e validatore di record SPF/DMARC/MTA-STS/TLS-RPT/BIMI.
- **Rete**: certificato e versioni TLS (anche STARTTLS), redirect e header di sicurezza
  HTTP, controllo porte TCP con banner.
- **Utilità**: calcolatore di subnet IPv4/IPv6, decoder (certificati, CSR, JWT, Base64,
  URL, hex, timestamp, hash), "il mio IP".

Un unico binario Go che serve frontend e API. Gira in un container LXC su Proxmox,
dietro Cloudflare Tunnel e Cloudflare Access.

## Sviluppo

```sh
make run          # http://127.0.0.1:8080, usa 1.1.1.1 come resolver
make check        # vet + test + controllo gofmt
go test ./internal/mailcheck -run TestSPF -v   # un singolo test
```

## Installazione nel container (Debian)

```sh
apt install unbound
cp deploy/unbound-strumentiweb.conf /etc/unbound/unbound.conf.d/strumentiweb.conf
systemctl restart unbound
dig @127.0.0.1 example.com +dnssec     # deve rispondere con flag "ad"

cp deploy/strumentiweb.env /etc/default/strumentiweb
cp deploy/strumentiweb.service /etc/systemd/system/
# dalla macchina di sviluppo:  make deploy HOST=root@<container>
systemctl enable --now strumentiweb
```

Cloudflare Tunnel: `cloudflared` nello stesso container, public hostname che punta a
`http://localhost:8080`. Proteggere l'hostname con un'applicazione Cloudflare Access.
Se `cloudflared` gira in un altro container, impostare `STRUMENTIWEB_LISTEN=0.0.0.0:8080`
e limitare la porta con il firewall di Proxmox.

Verifica della porta 25 in uscita: `nc -vz gmail-smtp-in.l.google.com 25`.

## Licenza

Codice sotto licenza [MIT](LICENSE). Sono esclusi il logo e la favicon peresempio
(`internal/web/static/img/peresempio.png`, `internal/web/static/favicon.ico`), marchi di
peresempio, e i font Press Start 2P e VT323 in `internal/web/static/fonts`, distribuiti
sotto SIL Open Font License (testi della licenza nella stessa cartella).
