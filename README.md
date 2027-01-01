# certcheck

[![CI](https://github.com/HalxDocs/certcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/HalxDocs/certcheck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/HalxDocs/certcheck)](https://github.com/HalxDocs/certcheck/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small command-line tool that checks when TLS certificates expire.

It is one Go binary with no dependencies. Use it by hand, in cron, or in CI to know before a certificate runs out.

For each host, certcheck reads the full chain the server sends. The result uses the certificate that expires first, which can be an intermediate certificate.

## Install

You do not need Go to use certcheck. Download a prebuilt binary for Linux, macOS or Windows from the [latest release](https://github.com/HalxDocs/certcheck/releases/latest).
Each release has binaries for amd64 and arm64, plus `checksums.txt`.

For example, on Linux amd64:

```sh
curl -LO https://github.com/HalxDocs/certcheck/releases/latest/download/certcheck-linux-amd64
curl -LO https://github.com/HalxDocs/certcheck/releases/latest/download/checksums.txt
sha256sum -c checksums.txt --ignore-missing
chmod +x certcheck-linux-amd64
./certcheck-linux-amd64 example.com
```

If you have Go 1.21 or newer, you can also install it with:

```sh
go install github.com/HalxDocs/certcheck@latest
```

Or build from the source:

```sh
go build -o certcheck .
```

## Usage

```text
certcheck [flags] host[:port] ...
```

Examples:

```sh
# check one host
certcheck example.com

# check several hosts and warn below 14 days
certcheck -days 14 example.com github.com example.com:8443

# also check trust and hostname
certcheck -verify example.com

# read hosts from a file
certcheck -file hosts.txt

# read hosts from stdin and print JSON
cat hosts.txt | certcheck -json

# check a certificate file on disk, without a network connection
certcheck -cert /etc/letsencrypt/live/example.com/fullchain.pem

# check a certificate file and verify it for a host
certcheck -cert renewed.pem -verify example.com

# send an alert to a webhook when a host needs attention
certcheck -file hosts.txt -webhook https://hooks.example.com/certcheck

# do not warn about valid certificates, only warn about expired ones
certcheck -days 0 example.com
```

Input can be `example.com`, `example.com:8443`, `https://example.com/path`, or a bare IPv6 address such as `::1`.
Blank lines and lines that start with `#` are ignored in `-file` and in stdin.
With `-file`, certcheck also checks any hosts given as arguments.

Example `hosts.txt`:

```text
# production
example.com
github.com:443
example.com:8443
```

## Local certificate files

With `-cert path`, certcheck reads a PEM file and does not open any network connection.
The first certificate in the file is the leaf. The other certificates are the chain.
This is useful to check a renewed certificate before you deploy it.

The result uses the leaf host name (its first DNS name, or its subject common name) as `HOST`.
If you give host names as arguments, certcheck checks the file for each of them instead, and `-verify` checks each name against the leaf.

With `-verify`, certcheck checks the trust chain in the file against the system roots (the trust store of the machine), the same as for a network host.
It also checks that the host name matches the leaf.
A file that only has the leaf, without the intermediate certificates, may fail this check with `unknown authority`.

A missing file, an unreadable file, or a file with no certificate prints an error and exits with code 2.
`-cert` cannot be used together with `-file`.

## Output

```text
HOST             DAYS  EXPIRES                   STATUS
example.com:443  61    2027-03-03T23:59:59Z      OK
```

Status values:

| Status    | Meaning                                                           |
| --------- | ----------------------------------------------------------------- |
| `OK`      | More than `-days` days are left.                                  |
| `WARN`    | `-days` days or fewer are left.                                   |
| `EXPIRED` | A certificate in the chain is expired.                            |
| `NOT_YET_VALID` | A certificate in the chain is not valid yet (its start date is in the future). |
| `WEAK`    | A certificate in the chain has a weak key or signature hash.    |
| `INVALID` | `-verify` is set, and the certificate is not trusted or does not match the host. |
| `ERROR`   | The host could not be reached or gave no certificate.             |

The `ERROR` line also includes the reason, for example `no such host`.

## JSON output

With `-json`, each result has these fields:

| Field        | Meaning                                                        |
| ------------ | -------------------------------------------------------------- |
| `host`, `port` | The target that was checked.                                 |
| `days_left`  | Days left on the certificate that expires first.               |
| `not_after`  | Expiry time of that certificate, in UTC.                       |
| `status`     | One of the status values above.                                |
| `error_kind` | Short error class: `input`, `dns`, `timeout`, `refused`, `tls`, `verify`, `other`. |
| `weak`       | Weak settings found, when there are any, for example `leaf: weak signature hash SHA-1`. |
| `error`      | Error text, when there is one.                                 |
| `chain`      | Every certificate the server sent: subject, dates, days left, and a leaf mark. |

`error_kind` lets a script tell a typo (`dns`) from a firewall (`timeout`) or a server problem (`tls`).

## Flags

| Flag        | Default | Meaning                                                    |
| ----------- | ------- | ---------------------------------------------------------- |
| `-port`     | `443`   | Port to use when the host has none.                        |
| `-days`     | `30`    | Warn when a certificate has this many days or fewer.       |
| `-timeout`  | `10s`   | Dial timeout per host.                                     |
| `-workers`  | `8`     | Number of hosts checked at the same time.                  |
| `-verify`   | `false` | Also check that the chain is trusted and matches the host. |
| `-file`     | (none)  | Read hosts from this file, one per line.                   |
| `-cert`     | (none)  | Check a PEM certificate file on disk, without a network connection. |
| `-json`     | `false` | Print results as JSON.                                     |
| `-webhook`  | (none)  | POST a JSON alert to this URL when a host is `WARN`, `EXPIRED`, `NOT_YET_VALID`, `WEAK` or `INVALID`. |
| `-version`  | `false` | Print the version and exit.                                |

## Weak certificates

certcheck checks every certificate in the chain for weak settings:

- RSA keys under 2048 bits.
- Weak signature hashes: MD2, MD5 and SHA-1.

When it finds one, the status is `WEAK`. The result lists each finding in the `weak` JSON field, and the table shows it after the status.

```text
HOST          DAYS  EXPIRES                   STATUS
example.com   70    2027-03-12T00:00:00Z      WEAK: leaf: RSA key is 1024 bits (less than 2048)
```

## Webhook alerts

With `-webhook URL`, certcheck sends one HTTP POST after the normal output when any host is `WARN`, `EXPIRED`, `NOT_YET_VALID`, `WEAK` or `INVALID`.
It sends nothing when every host is `OK` or `ERROR`.

The request has `Content-Type: application/json` and this body:

```json
{
  "text": "certcheck: 1 host(s) need attention\nWARN example.com:443 (12 days left)",
  "results": [ /* the same objects as -json */ ]
}
```

`text` is a short plain message. Many chat and alert services, such as Slack and ntfy, accept this field directly.
If the request fails or the URL does not return a 2xx code, certcheck prints the error and exits with code 2.

## Exit codes

- `0`: every certificate is `OK`.
- `1`: at least one certificate is `WARN`, `EXPIRED`, `NOT_YET_VALID`, `WEAK`, `INVALID`, or `ERROR`.
- `2`: usage or output error.

## Notes

Without `-verify`, certcheck checks only expiry dates. It does not check whether the certificate is trusted or matches the hostname.
Use `-verify` when the result must mean "this host is safe to talk to".

## Run on a schedule

### cron

This checks the hosts in `hosts.txt` every day at 06:00 and sends a webhook alert when a host needs attention.
Set the real URL in the file, or read it from your secret store.

```cron
0 6 * * * /usr/local/bin/certcheck -file /etc/certcheck/hosts.txt -webhook "$CERTCHECK_WEBHOOK" >/var/log/certcheck.log 2>&1
```

### GitHub Actions

This workflow runs every day at 06:00 UTC and on manual start.
Add your webhook URL as a repository secret named `CERTCHECK_WEBHOOK`.

```yaml
name: Certcheck

on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-go@v5
        with:
          go-version: stable
      - run: go install github.com/HalxDocs/certcheck@latest
      - name: Check certificates
        env:
          CERTCHECK_WEBHOOK: ${{ secrets.CERTCHECK_WEBHOOK }}
        run: |
          printf 'example.com\ngithub.com\n' > hosts.txt
          "$(go env GOPATH)/bin/certcheck" -file hosts.txt -webhook "$CERTCHECK_WEBHOOK"
```

## Contributing

Feedback, bug reports and pull requests are welcome.
Read [CONTRIBUTING.md](CONTRIBUTING.md) for how to report a bug, set up Go, and send a change.

The project has no third-party dependencies. Tests must not need the internet.

For a quick local check:

```sh
go build -o certcheck .
go vet ./...
go test ./...
```

## License

MIT. See [LICENSE](LICENSE).
