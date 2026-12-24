#!/bin/sh
# Bind-mount socket log của journald vào chroot SFTP để internal-sftp ghi được log
mkdir -p /home/sftpuser/dev
touch /home/sftpuser/dev/log
mountpoint -q /home/sftpuser/dev/log || mount --bind /run/systemd/journal/dev-log /home/sftpuser/dev/log
