#!/bin/bash
sudo systemctl restart honeyguard-sender && sleep 8 && systemctl is-active honeyguard-sender && tail -3 ~/sender.log
