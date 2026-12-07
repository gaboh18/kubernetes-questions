set -eu
getent group docker >/dev/null || addgroup -S docker
adduser -D q13guest
adduser -D q13operator
addgroup q13guest docker
addgroup q13operator docker
dockerd --host=unix:///var/run/docker.sock --group=docker --iptables=false --ip6tables=false --bridge=none --storage-driver=vfs >/tmp/dockerd.log 2>&1 &
daemon="$!"
trap 'kill "$daemon" 2>/dev/null || true' TERM INT
while ! docker version --format '{{.Server.Version}}' >/dev/null 2>&1; do
    kill -0 "$daemon"
    sleep 1
done
chmod 0666 /var/run/docker.sock
su -s /bin/sh q13guest -c 'echo $$ > /tmp/cks-q13-guest.pid; exec sleep 14400' &
wait "$daemon"
