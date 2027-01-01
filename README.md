# certcheck

A small command-line tool that checks when TLS certificates expire.

It is one Go binary with no dependencies. Use it by hand, in cron, or in CI to know before a certificate runs out.

## Install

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

# read hosts from a file or stdin, print JSON
cat hosts.txt | certcheck -json

# do not warn about valid certificates, only warn about expired ones
certcheck -days 0 example.com
```

Input can be `example.com`, `example.com:8443`, `https://example.com/path`, or a bare IPv6 address such as `::1`.
Blank lines and lines that start with `#` are ignored when read from stdin or a pipe.

## Output

```text
HOST             DAYS  EXPIRES                   STATUS
example.com:443  61    2027-03-03T23:59:59Z      OK
```

Status values:

| Status  | Meaning                                                   |
| ------- | --------------------------------------------------------- |
| `OK`    | More than `-days` days are left.                          |
| `WARN`  | `-days` days or fewer are left.                           |
| `EXPIRED` | The certificate is expired.                             |
| `ERROR` | The host could not be reached or gave no certificate.     |

## Flags

| Flag        | Default | Meaning                                         |
| ----------- | ------- | ----------------------------------------------- |
| `-port`     | `443`   | Port to use when the host has none.             |
| `-days`     | `30`    | Warn when a certificate has this many days or fewer. |
| `-timeout`  | `10s`   | Dial timeout per host.                          |
| `-workers`  | `8`     | Number of hosts checked at the same time.       |
| `-json`     | `false` | Print results as JSON.                          |
| `-version`  | `false` | Print the version and exit.                     |

## Exit codes

- `0`: every certificate is `OK`.
- `1`: at least one certificate is `WARN`, `EXPIRED`, or `ERROR`.
- `2`: usage or output error.

## Notes

`certcheck` checks only the expiry date. It does not check whether the certificate is trusted or matches the hostname.
Do not use its output as proof that a host is safe to talk to.

## License

MIT. See [LICENSE](LICENSE).
