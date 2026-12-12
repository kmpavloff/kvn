# A throwaway "VPS" for the integration test: Debian 12 with systemd as
# PID 1 and sshd allowing password login.
#
# VARIANT=root (default): root password login allowed, like a fresh cloud
# server. The root password is set at test time via chpasswd on stdin.
#
# VARIANT=sudo: like a stock Debian/Ubuntu install. Root has no password,
# sshd has "PermitRootLogin ${ROOT_LOGIN}" (default prohibit-password), and
# there is a normal user "kvnadmin" in the sudo group; its password is set
# at test time via chpasswd on stdin.
ARG BASE=debian:12
FROM ${BASE}
ARG VARIANT=root
ARG ROOT_LOGIN=prohibit-password
ENV container=docker DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus openssh-server iproute2 ca-certificates \
      $([ "$VARIANT" = sudo ] && echo sudo) \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty.target console-getty.service systemd-firstboot.service systemd-udevd.service \
      systemd-udevd-kernel.socket systemd-udevd-control.socket sys-kernel-config.mount \
 && systemctl enable ssh.service \
 && mkdir -p /etc/ssh/sshd_config.d \
 && if [ "$VARIANT" = sudo ]; then \
      printf 'PermitRootLogin %s\nPasswordAuthentication yes\n' "$ROOT_LOGIN" > /etc/ssh/sshd_config.d/50-cloud-init.conf \
      && useradd -m -s /bin/bash -G sudo kvnadmin \
      && passwd -d root && passwd -l root; \
    else \
      printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/50-cloud-init.conf \
      && passwd -l root; \
    fi
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
