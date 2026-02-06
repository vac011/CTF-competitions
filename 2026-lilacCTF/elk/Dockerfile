FROM ubuntu:24.04

RUN apt-get update && apt-get -y upgrade \
    && apt-get install -y xinetd \
    && apt-get autoclean && apt-get clean

COPY ./pwn /
COPY ./ctf.xinetd /etc/xinetd.d/ctf
COPY ./entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh

RUN useradd -m ctf \
    && chmod 755 /pwn \
    && echo 'ctf - nproc 1500' >>/etc/security/limits.conf

ENTRYPOINT ["/entrypoint.sh"]

EXPOSE 8888
