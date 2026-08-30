FROM rockylinux/rockylinux:9.8


RUN dnf update -y && \
    dnf install -y \
    python3 \
    python3-pip \
    procps-ng \
    iproute \
    net-tools \
    iputils \
    tcpdump \
    nmap-ncat \
    lsof \
    vim-minimal \
    nano \
    && dnf clean all

# Python packages
RUN pip3 install --no-cache-dir \
    scapy \
    cryptography \
    pyyaml \
    psutil \
    netifaces \
    prettytable \
    aiohttp \
    paramiko

RUN dnf install -y gettext

RUN dnf install -y rsyslog

# Change: copy the repository source directly from the Docker build context.
# Reason: Dockerfile now lives in the repository root for upstream deployment.
COPY . /opt/veeam-decoy

COPY entrypoint.sh /entrypoint.sh

COPY log_collector.py /opt/log_collector.py

RUN chmod +x /entrypoint.sh


#RUN sed -i "s/from logging.handlers import TimedRotatingFileHandler, SysLogHandler/from logging.handlers import TimedRotatingFileHandler/g" \
#    $(grep -rl "SysLogHandler" /opt/veeam-decoy) && \
#    sed -i "s/syslog_handler = SysLogHandler(address='\/dev\/log')/syslog_handler = logging.StreamHandler()/g" \
#    $(grep -rl "SysLogHandler" /opt/veeam-decoy)

RUN mkdir -p /var/log/veeam


WORKDIR /opt/veeam-decoy


ENTRYPOINT ["/entrypoint.sh"]
