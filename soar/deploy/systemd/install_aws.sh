#!/bin/bash
# AWS: nohup 으로 띄운 SOAR/대시보드를 systemd 서비스로 전환 (재부팅·크래시 시 자동 재시작)
set -e
sudo cp ~/upload_nlp/systemd/honeyguard-soar.service ~/upload_nlp/systemd/honeyguard-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
# 기존 nohup 프로세스 종료 (python 프로세스만 정확히 지정)
OLD=$(pgrep -f '^/home/ubuntu/venv/bin/python3 -u soar_receiver.py' || true); [ -n "$OLD" ] && kill $OLD
OLD=$(pgrep -f '^/home/ubuntu/venv/bin/python3 /home/ubuntu/venv/bin/streamlit run dashboard_aws.py' || true); [ -n "$OLD" ] && kill $OLD
sleep 3
sudo systemctl enable --now honeyguard-soar.service honeyguard-dashboard.service
# 재시작 스크립트를 systemctl 로 교체
printf '#!/bin/bash\nsudo systemctl restart honeyguard-soar && sleep 12 && systemctl is-active honeyguard-soar && tail -3 ~/soar.log\n' > ~/restart_soar.sh
printf '#!/bin/bash\nsudo systemctl restart honeyguard-dashboard && sleep 8 && systemctl is-active honeyguard-dashboard\n' > ~/restart_dashboard.sh
chmod +x ~/restart_soar.sh ~/restart_dashboard.sh
sleep 15
systemctl is-active honeyguard-soar honeyguard-dashboard
systemctl is-enabled honeyguard-soar honeyguard-dashboard
pgrep -af 'soar_receiver|streamlit'
