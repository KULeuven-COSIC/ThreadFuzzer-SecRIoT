#!/bin/bash

function shutdown()
{
    echo "Shutting down"
    sudo ./third-party/ot-br-posix/script/server shutdown
    exec /bin/bash
    exit 0
}

trap shutdown TERM INT

set -m

echo "RUNNING DOCKER ENTRY POINT SCRIPT!!"

echo "[INFO]: create dummy network interface"
sudo ./scripts/docker/dummy_interface.sh

echo "[INFO]: hooking dummy interface up to otbr"
sed -i "s/eth0/dummy0/g" /etc/default/otbr-agent
sed -i "s/wlan0/dummy0/g" /etc/default/otbr-agent

chown -R syslog:adm /app/ThreadFuzzer/otbr-log
chown syslog:adm /app/ThreadFuzzer/syslog.conf
echo "[INFO]: starting custom rsyslog"
rsyslogd -n -f syslog.conf &

while [[ ! -S /dev/log ]]; do
    sleep 1
    echo "[ERROR]: rsyslog not active yet, waiting a second..."
done

echo "[INFO]: testing by calling logger"
logger "[INFO] test, test, this is a test..."

echo "[INFO]: syslog >>>"
grep "test, test, this is a test" /app/ThreadFuzzer/otbr-log/syslog | tail -n 1
echo "[INFO]: <<< syslog"

# NOTE: not necessary for each build
# for Nanoleaf
source venv/bin/activate && python3 scripts/helpers/tapo_plug_session.py &

sudo ip -6 route add fe80::/64 dev dummy0 metric 100
sudo ip -6 route add fe02::/16 dev dummy0 metric 100
ip link set eth0 multicast off

# echo "[INFO]: if all went right, otbr should now be running in the background"
echo "[INFO]: dropping into shell";

# in case we're testing the NANOLEAF lightbulb
# chmod 777 /tmp/tapo_pipe && chown root /tmp/tapo_pipe;

exec /bin/bash
