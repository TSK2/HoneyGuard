#!/bin/bash
sudo systemctl restart honeyguard-dashboard && sleep 8 && systemctl is-active honeyguard-dashboard
