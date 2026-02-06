FROM ubuntu:22.04

RUN sed -i "s/http:\/\/archive.ubuntu.com/http:\/\/mirrors.tuna.tsinghua.edu.cn/g" /etc/apt/sources.list \
    && apt-get update && apt-get -y upgrade \
    && apt-get install -y xinetd patchelf \
    && apt-get autoclean && apt-get clean

RUN mkdir -p /home/ctf/lib

COPY ./pwn /pwn
COPY ./child /child
COPY ./lib/libc.so.6 /home/ctf/lib/libc.so.6
COPY ./lib/ld-linux-x86-64.so.2 /home/ctf/lib/ld-linux-x86-64.so.2
COPY ./ctf.xinetd /etc/xinetd.d/ctf
COPY ./entrypoint.sh /entrypoint.sh

RUN chmod +x /home/ctf/lib/ld-linux-x86-64.so.2 && \
    patchelf --set-interpreter /home/ctf/lib/ld-linux-x86-64.so.2 --set-rpath /home/ctf/lib /pwn && \
    patchelf --set-interpreter /home/ctf/lib/ld-linux-x86-64.so.2 --set-rpath /home/ctf/lib /child

RUN chmod +x /entrypoint.sh

RUN useradd -m ctf \
    && chmod 755 /pwn /child \
    && echo 'ctf - nproc 1500' >>/etc/security/limits.conf \
    && chown -R ctf:ctf /home/ctf

ENTRYPOINT ["/entrypoint.sh"]

EXPOSE 8888
