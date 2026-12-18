# pinned (tag + digest); dependabot (docker) proposes updates
FROM python:3.14.11-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193

ARG VERSION

LABEL version="$VERSION"

# Optional build secret "cacert": a CA bundle for builds behind a TLS-inspecting proxy.
# It is only mounted during this step and not stored in the image. CI builds without it.
#   docker build --secret id=cacert,src=/etc/ssl/certs/ca-certificates.crt ...
# pip install is retried: right after a release some PyPI CDN nodes still serve
# an index without the new version (release 2.20261218.1 failed on that).
RUN --mount=type=secret,id=cacert,target=/etc/ssl/certs/ca-certificates.crt,required=false \
    apk add --no-cache whois && \
    for i in 1 2 3 4 5 6; do \
        PIP_CERT=/etc/ssl/certs/ca-certificates.crt pip install --no-cache-dir --root-user-action=ignore \
            -i https://pypi.org/simple/ whoisdomain==$VERSION && exit 0; \
        echo "pip install failed (try $i)"; [ "$i" = 6 ] || sleep 30; \
    done; exit 1

ENTRYPOINT ["whoisdomain"]

# in the absense of a command we execute --help
CMD ["--help"]
