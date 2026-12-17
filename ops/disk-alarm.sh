#!/usr/bin/env bash
# Veri diski doluluk alarmı (guide-disk-alarm.timer). journald'a uyarı yazar:
#   journalctl -t guide-disk-alarm
# Eşikler: UYARI < %20 serbest, KRİTİK < GUIDE_MIN_FREE_PERCENT+5 (varsayılan %15).
set -eu
DATA=/var/lib/guide
FREE=$((100 - $(df --output=pcent "$DATA" | tail -1 | tr -dc '0-9')))
CRIT=15
if [ "$FREE" -lt "$CRIT" ]; then
  logger -p daemon.crit -t guide-disk-alarm "KRİTİK: $DATA serbest %$FREE (< %$CRIT); yeni yüklemeler yakında 507 ile reddedilecek"
  exit 1
elif [ "$FREE" -lt 20 ]; then
  logger -p daemon.warning -t guide-disk-alarm "UYARI: $DATA serbest %$FREE (< %20)"
fi
