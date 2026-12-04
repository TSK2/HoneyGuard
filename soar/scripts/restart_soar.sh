#!/bin/bash
sudo systemctl restart honeyguard-soar && sleep 12 && systemctl is-active honeyguard-soar && tail -3 ~/soar.log
