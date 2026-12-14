# A throwaway "VPS" for the integration test: Debian 12 with systemd as
# PID 1 and sshd allowing password login.
#
# PACKAGES: the provisioner's apt packages (provision.Packages; the test
# passes them, so there is no second list to keep in sync). Set by default
# ("fast" mode): they are pre-installed in a layer shared by all variants
# and the apt lists are kept, so the provisioner's package step finds
# everything present and the Docker layer cache makes repeated runs fast.
# Empty (KVN_IT_CLEAN=1): the bare system, so the provisioner's real
# package installation is exercised.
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
ENV container=docker DEBIAN_FRONTEND=noninteractive
ARG PACKAGES=
# Installed like the provisioner does (apt-get install, with recommends).
# policy-rc.d keeps maintainer scripts from starting services during the
# build; they are still enabled and start under systemd, as on a
# provisioned server.
RUN if [ -n "$PACKAGES" ]; then \
      printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d \
      && apt-get update && apt-get -y -q upgrade && apt-get -y -q install $PACKAGES \
      && rm -f /usr/sbin/policy-rc.d; \
    fi
ARG VARIANT=root
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus openssh-server iproute2 ca-certificates \
      $([ "$VARIANT" = sudo ] && echo sudo) \
 && { [ -n "$PACKAGES" ] || rm -rf /var/lib/apt/lists/*; } \
 && systemctl mask getty.target console-getty.service systemd-firstboot.service systemd-udevd.service \
      systemd-udevd-kernel.socket systemd-udevd-control.socket sys-kernel-config.mount \
 && systemctl enable ssh.service
ARG ROOT_LOGIN=prohibit-password
RUN mkdir -p /etc/ssh/sshd_config.d \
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
