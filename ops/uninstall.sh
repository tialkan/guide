#!/usr/bin/env bash
# GUIDE edge kaldırma. Veri (/var/lib/guide) ve ayarlar (/etc/guide) SİLİNMEZ.
# Kalıcı silme bilinçli ve ayrı bir adımdır (docs/ops/rollback.md §Kaldırma).
# Kullanım: sudo ./ops/uninstall.sh [--keep-user]
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "root olarak çalıştırın" >&2; exit 2; }
KEEP_USER=0; [ "${1:-}" = "--keep-user" ] && KEEP_USER=1
systemctl disable --now guide-edge.service guide-disk-alarm.timer guide-checkpoint.timer guide-audit-export.timer guide-backup.timer 2>/dev/null || true
rm -f /etc/systemd/system/guide-edge.service /etc/systemd/system/guide-disk-alarm.{service,timer} \
      /etc/systemd/system/guide-checkpoint.{service,timer} /etc/systemd/system/guide-audit-export.{service,timer} \
      /etc/systemd/system/guide-backup.{service,timer} /etc/systemd/journald.conf.d/guide.conf
rm -rf /etc/systemd/system/guide-edge.service.d /etc/systemd/system/guide-disk-alarm.service.d
systemctl daemon-reload
rm -rf /opt/guide
if [ "$KEEP_USER" -eq 0 ] && id guide >/dev/null 2>&1; then userdel guide || true; fi
echo "Kaldırıldı. Korunanlar: /var/lib/guide (veri, anahtarlar, denetim), /etc/guide (ayar, ara CA)."
