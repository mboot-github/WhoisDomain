# Docker

[Docker](https://hub.docker.com/r/mbootgithub/whoisdomain)

 * Images are built and pushed by the release workflow for every version tag:
   `mbootgithub/whoisdomain:<version>` and `:latest`, for linux/amd64 and linux/arm64.
 * The Docker Hub page shows README.md: the release workflow updates it after each push
   (workflow `dockerhub-description.yml`, also runnable by hand). Needs a Docker Hub token with
   Read, Write, Delete scope (secret `DOCKERHUB_DESCRIPTION_TOKEN`, else `DOCKERHUB_TOKEN`).
 * docker pull mbootgithub/whoisdomain:latest
 * docker pull mbootgithub/whoisdomain:2.20261218.1 # a fixed version
 * docker run mbootgithub/whoisdomain -V # show version
 * docker run mbootgithub/whoisdomain -d google.com # run one domain
 * docker run mbootgithub/whoisdomain -a # run all tld
 * docker run mbootgithub/whoisdomain -d google.com -j | jq -r . # run one domains , output in json and reformat with jq
 * docker run mbootgithub/whoisdomain -d google.com -j | jq -r '.expiration_date' # output only expire date
 * docker run mbootgithub/whoisdomain -d google.com -j | jq -r '[ .expiration_date, .creation_date ]'

## Local build
 * `make -f Makefile.docker docker` builds the version in `whoisdomain/version.py` from PyPI and runs it on testdata.
 * Behind a TLS-inspecting proxy add `CACERT=/etc/ssl/certs/ca-certificates.crt`
   (BuildKit secret, only used during the build, not stored in the image).
