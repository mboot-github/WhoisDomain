FROM python:alpine

ARG VERSION

LABEL version="$VERSION"

# Optional build secret "cacert": a CA bundle for builds behind a TLS-inspecting proxy.
# It is only mounted during this step and not stored in the image. CI builds without it.
#   docker build --secret id=cacert,src=/etc/ssl/certs/ca-certificates.crt ...
RUN --mount=type=secret,id=cacert,target=/etc/ssl/certs/ca-certificates.crt,required=false \
    apk add --no-cache whois && \
    PIP_CERT=/etc/ssl/certs/ca-certificates.crt pip install --no-cache-dir --root-user-action=ignore \
        -i https://pypi.org/simple/ whodap tld whoisdomain==$VERSION

ENTRYPOINT ["whoisdomain"]

# in the absense of a command we execute --help
CMD ["--help"]
