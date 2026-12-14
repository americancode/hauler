# builder stage
ARG BUILDPLATFORM
ARG TARGETOS
ARG TARGETARCH
FROM --platform=${BUILDPLATFORM} docker.io/library/golang:1.27.4 AS builder

ARG VERSION=devel
ARG COMMIT
ARG BUILD_TIME
ARG TARGETOS=linux
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
ARG PROJECT=hauler.dev/go/hauler/v2

WORKDIR /workspace

COPY go.mod go.sum ./
COPY internal/third_party ./internal/third_party
RUN go mod download
COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOEXPERIMENT=boringcrypto go build \
    -trimpath -ldflags "-s -w \
    -X ${PROJECT}/internal/version.gitVersion=${VERSION} \
    -X ${PROJECT}/internal/version.gitCommit=${COMMIT} \
    -X ${PROJECT}/internal/version.gitTreeState=clean \
    -X ${PROJECT}/internal/version.buildDate=${BUILD_TIME}" \
    -o /hauler ./cmd/hauler/.

RUN echo "hauler:x:1001:1001::/home/hauler:" > /etc/passwd \
&& echo "hauler:x:1001:hauler" > /etc/group \
&& mkdir /home/hauler \
&& mkdir /store \
&& mkdir /fileserver \
&& mkdir /registry

# Trivy release binary, downloaded for the target image architecture.
FROM alpine:3.23 AS trivy
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) TRIVY_ARCH=64bit ;; \
      arm64) TRIVY_ARCH=ARM64 ;; \
      *) echo "unsupported Trivy architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    TRIVY_FILE="trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz"; \
    TRIVY_URL="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
    apk add --no-cache ca-certificates curl; \
    echo "Downloading Trivy ${TRIVY_VERSION} for ${TARGETARCH}"; \
    curl --fail --location --retry 3 --retry-all-errors "${TRIVY_URL}/${TRIVY_FILE}" --output /tmp/trivy.tar.gz; \
    curl --fail --location --retry 3 --retry-all-errors "${TRIVY_URL}/trivy_${TRIVY_VERSION}_checksums.txt" --output /tmp/checksums.txt; \
    checksum="$(awk -v file="${TRIVY_FILE}" '$2 == file { print $1; exit }' /tmp/checksums.txt)"; \
    test -n "${checksum}"; \
    printf '%s  %s\n' "${checksum}" /tmp/trivy.tar.gz | sha256sum -c -; \
    tar -xzf /tmp/trivy.tar.gz -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy

# release stage
FROM alpine:3.23 AS release

RUN apk update && \
    apk upgrade --no-cache && \
    apk add --no-cache openssl ca-certificates yq

RUN addgroup -g 1001 -S hauler && \
    adduser -u 1001 -S -G hauler -h /home/hauler hauler && \
    mkdir -p /home/hauler/.cache/trivy /tmp /store /registry /fileserver && \
    chown -R hauler:hauler /home/hauler /tmp /store /registry /fileserver && \
    chown -R hauler:hauler /usr/local/share/ca-certificates /etc/ssl/certs && \
    chown hauler:hauler /etc/ca-certificates.conf && \
    chmod 755 /usr/local/share/ca-certificates /etc/ssl/certs /usr/sbin/update-ca-certificates

COPY --from=builder --chown=hauler:hauler /home/hauler/. /home/hauler
COPY --from=builder --chown=hauler:hauler /hauler /usr/local/bin/hauler
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

ENV TRIVY_CACHE_DIR=/home/hauler/.cache/trivy
USER hauler
RUN update-ca-certificates
ENTRYPOINT [ "hauler" ]

# debug stage
FROM alpine:3.23 AS debug
ARG TARGETARCH=amd64

RUN apk update && \
    apk upgrade --no-cache && \
    apk add --no-cache git ca-certificates yq

RUN addgroup -g 1001 hauler && \
    adduser -u 1001 -G hauler -s /bin/sh -D hauler

# Allow update-ca-certificates to run after switching away from root.
RUN chown -R hauler:hauler /usr/local/share/ca-certificates && \
    chown -R hauler:hauler /etc/ssl/certs && \
    chown hauler:hauler /etc/ca-certificates.conf && \
    chmod 755 /usr/local/share/ca-certificates && \
    chmod 755 /etc/ssl/certs && \
    chmod 755 /usr/sbin/update-ca-certificates

ENV KUBECTL_VERSION="1.33.3" \
    HELM_VERSION="3.18.6"

RUN wget -O kubectl https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl && \
    chmod +x kubectl && \
    mv kubectl /usr/local/bin/

RUN wget -O helm-v${HELM_VERSION}-linux-${TARGETARCH}.tar.gz https://get.helm.sh/helm-v${HELM_VERSION}-linux-${TARGETARCH}.tar.gz && \
    tar -zxvf helm-v${HELM_VERSION}-linux-${TARGETARCH}.tar.gz && \
    mv linux-${TARGETARCH}/helm /usr/local/bin/helm && \
    rm -rf linux-${TARGETARCH} helm-v${HELM_VERSION}-linux-${TARGETARCH}.tar.gz

ENV HELM_CONFIG_HOME=/home/hauler/.config/helm \
    HELM_DATA_HOME=/home/hauler/.local/share/helm \
    HELM_CACHE_HOME=/home/hauler/.cache/helm

RUN mkdir -p "$HELM_CONFIG_HOME" "$HELM_DATA_HOME" "$HELM_CACHE_HOME" && \
    chown -R hauler:hauler /home/hauler

USER hauler

RUN update-ca-certificates && \
    helm plugin install https://github.com/databus23/helm-diff && \
    kubectl version --client && \
    helm version --short && \
    helm plugin list

COPY --from=builder --chown=hauler:hauler /home/hauler/. /home/hauler
COPY --from=builder --chown=hauler:hauler /hauler /usr/local/bin/hauler
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

ENV TRIVY_CACHE_DIR=/home/hauler/.cache/trivy

WORKDIR /home/hauler
