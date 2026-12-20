#!/system/bin/sh
MODDIR=${0%/*}
CONFIG_DIR=/data/adb/tricky_store

# Kill daemon and supervisor
for pid in $(pidof TEESimulator) $(pidof supervisor) $(pidof daemon); do
    kill -9 "$pid" 2>/dev/null
done

# Stop the luna tracer watcher and drop its bookkeeping files.
if [ -f /data/local/tmp/lunatrace_watch.pid ]; then
    kill "$(cat /data/local/tmp/lunatrace_watch.pid)" 2>/dev/null
fi
rm -f /data/local/tmp/lunatrace_watch.pid /data/local/tmp/lunatrace_done /data/local/tmp/lunatrace_watch.log

rm -rf "$CONFIG_DIR/persistent_keys"
rm -f "$CONFIG_DIR/tee_status.txt"
rm -f "$CONFIG_DIR/boot_hash.bin" "$CONFIG_DIR/boot_key.bin"
rm -f "$CONFIG_DIR/security_patch.txt" "$CONFIG_DIR/security_patch.txt.next" "$CONFIG_DIR/last_bulletin_fetch.json"

# Debug diagnostics live on external storage; remove them on uninstall.
rm -rf /data/media/0/TEESimulator
