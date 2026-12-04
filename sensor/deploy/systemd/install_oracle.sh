#!/bin/bash
# Oracle: nohup 으로 띄운 log_sender 를 systemd 서비스로 전환 (Cowrie 는 docker restart=unless-stopped 로 이미 자동 재시작)
set -e
sudo cp ~/hg_upload/systemd/honeyguard-sender.service /etc/systemd/system/
sudo systemctl daemon-reload
OLD=$(pgrep -f '^/home/ubuntu/ai_env/bin/python -u log_sender.py' || true); [ -n "$OLD" ] && kill $OLD
sleep 2
sudo systemctl enable --now honeyguard-sender.service
printf '#!/bin/bash\nsudo systemctl restart honeyguard-sender && sleep 8 && systemctl is-active honeyguard-sender && tail -3 ~/sender.log\n' > ~/restart_sender.sh
chmod +x ~/restart_sender.sh
sleep 10
systemctl is-active honeyguard-sender; systemctl is-enabled honeyguard-sender
pgrep -af log_sender
P=$(systemctl show -p MainPID --value honeyguard-sender); sudo kill -9 $P; sleep 10
echo "after kill: $(systemctl is-active honeyguard-sender) restarts=$(systemctl show -p NRestarts --value honeyguard-sender)"
grep -E "체크포인트|모니터링" ~/sender.log | tail -2
tail -2 ~/sender.log
