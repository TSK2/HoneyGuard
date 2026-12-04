#!/bin/bash
# 교수님께 보호 효과 보여드릴 때 (AWS 에서 실행): bash ~/show_protect.sh
echo "################ 1. 지금 시점 재분석 ################"
sudo /home/ubuntu/venv/bin/python /home/ubuntu/protect_analysis.py /home/ubuntu/protect_report_now.txt 2>/dev/null | sed -n '1,11p'
echo
echo "################ 2. 일별 자동 리포트 추이 ################"
printf "%-12s %-22s %-22s %s\n" "날짜" "두곳 모두 접근 IP" "허니팟 선행" "방화벽 차단 패킷"
for f in ~/protect_reports/*.txt; do
  d=$(basename "$f" .txt)
  a=$(grep -o '접근한 IP: [0-9]*개' "$f" | grep -o '[0-9]*')
  b=$(grep -o '먼저 관측된 IP: [0-9]*개 ([0-9]*%)' "$f" | grep -o '[0-9]*개 ([0-9]*%)')
  c=$(grep -o '버린 패킷: [0-9,]*개' "$f" | grep -o '[0-9,]*')
  printf "%-12s %-22s %-22s %s\n" "$d" "$a" "$b" "$c"
done
echo
echo "################ 3. 실제로 패킷을 막고 있는 차단 규칙 (상위 5) ################"
sudo iptables -L INPUT -v -n -x | awk '$3=="DROP" && $1>0 {print "  패킷 " $1 "개  <- " $8}' | sort -t' ' -k3 -n -r | head -5
echo "  현재 차단 규칙 수: $(sudo iptables -L INPUT -n | grep -c DROP)"
