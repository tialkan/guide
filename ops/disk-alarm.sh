#!/usr/bin/env bash
# Veri diski doluluk alarmı (guide-disk-alarm.timer). journald'a uyarı yazar:
#   journalctl -t guide-disk-alarm
# Eşikler: KRİTİK < GUIDE_MIN_FREE_PERCENT+5 (varsayılan %15), UYARI < KRİTİK+5 (varsayılan %20).
set -eu
DATA=/var/lib/guide
# Bağlama koşulu birimde değil burada denetlenir: atlanan birim `failed` olmaz ve alarm susar.
# rootfs.conf, install.sh --allow-rootfs ile ayrı disksiz kurulan laboratuvar sunucusunu gösterir.
if ! mountpoint -q "$DATA" && [ ! -e /etc/systemd/system/guide-edge.service.d/rootfs.conf ]; then
  logger -p daemon.crit -t guide-disk-alarm "KRİTİK: $DATA bağlı değil; edge başlamaz"
  exit 1
fi
FREE=$((100 - $(df --output=pcent "$DATA" | tail -1 | tr -dc '0-9')))
MIN="$(awk -F= '/^GUIDE_MIN_FREE_PERCENT=/{print $2}' /etc/guide/guide.env 2>/dev/null | tr -dc '0-9' || true)"
CRIT=$((${MIN:-10} + 5)); WARN=$((CRIT + 5))
if [ "$FREE" -lt "$CRIT" ]; then
  logger -p daemon.crit -t guide-disk-alarm "KRİTİK: $DATA serbest %$FREE (< %$CRIT); yeni yüklemeler yakında 507 ile reddedilecek"
  exit 1
elif [ "$FREE" -lt "$WARN" ]; then
  logger -p daemon.warning -t guide-disk-alarm "UYARI: $DATA serbest %$FREE (< %$WARN)"
fi
