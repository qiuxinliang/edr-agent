FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    libssl3 \
    libcurl4 \
    libsqlite3-0 \
    iproute2 \
    nftables \
    iptables \
    util-linux \
    bash \
    && rm -rf /var/lib/apt/lists/*

ARG FDSENSOR_BIN=edr_agent

COPY ${FDSENSOR_BIN} /usr/local/bin/FDSensor
COPY scripts/linux_isolate_host.sh scripts/linux_isolate_iptables.sh /usr/local/bin/
COPY config/ /etc/edr/config/

RUN useradd -r -s /usr/sbin/nologin edragent
RUN mkdir -p /var/log/edr /var/lib/edr
RUN chown edragent:edragent /var/log/edr /var/lib/edr

USER edragent

ENV EDR_CONFIG_PATH=/etc/edr/config
ENV EDR_LOG_PATH=/var/log/edr
ENV EDR_DATA_PATH=/var/lib/edr

ENTRYPOINT ["FDSensor"]
