---
name: Bug report
about: A lookup fails, returns wrong data, or raises an error
title: ''
labels: ''
assignees: ''

---

## Describe the bug
What went wrong, in one or two sentences.

## Domain and command
The domain and how you called whoisdomain, e.g.:

```
whoisdomain -d example.com
```
or
```python
import whoisdomain
d = whoisdomain.query("example.com")
```

## Output
The error (full traceback) or the wrong field values.

```
paste here
```

## Expected
What you expected instead (e.g. the value the registry's whois shows).

## Raw whois output (optional, helps most for parse errors)
`whoisdomain -p --whoisOnly -d example.com` or `whois example.com`; remove personal data if needed.

```
paste here
```

## Environment
- whoisdomain version (`whoisdomain -V`):
- Python version (`python3 -V`):
- OS (Linux distro, macOS, Windows, Docker image tag):
- whois cli (`whois --version`, or path), if not using the Docker image:

## Additional context
Anything else: proxy, network restrictions, rdap vs whois, a cache in use.
