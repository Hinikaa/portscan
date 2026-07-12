# portscan

Threaded TCP port scanner. Standard library only.

## Usage

```
python3 portscan.py <host> [ports] [--timeout SECONDS] [--workers N]
```

`ports` accepts a range (`1-1024`), a list (`22,80,443`), or both
(`1-100,443,8000-8100`). Defaults to `1-1024`.

## Example

```
$ python3 portscan.py scanme.nmap.org 20-25,80,443
scanning scanme.nmap.org (45.33.32.156), 8 port(s)...
  22/tcp  open  ssh
  80/tcp  open  http
```

## Notes

- Connect-scan only (`connect()`, not a raw SYN scan), so it needs no
  elevated privileges but is easier for the target to log than a SYN scan.
- Only scan hosts you have permission to scan.

## License

MIT, see `LICENSE`.
