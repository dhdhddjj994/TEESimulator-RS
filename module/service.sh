MODDIR=${0%/*}
cd $MODDIR

# Fork-based supervisor for instant restart
./supervisor ./daemon "$MODDIR" &

# Debug builds ship diag.sh; its presence enables the external-storage diagnostic plane.
if [ -f "$MODDIR/diag.sh" ]; then
  . "$MODDIR/diag.sh"
  diag_setup
fi

# Luna behavior tracer: the watcher always runs and idles until
# /data/adb/tricky_store/luna_trace.txt exists, so the list may be created at any
# time — before or after boot — and is picked up within seconds.
echo "$(date +%F-%T) boot: service.sh launching luna.sh watcher" >>/data/local/tmp/lunatrace_watch.log
"$MODDIR/luna.sh" start

# Clear logd size persist properties once boot completes
(
  until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 1
  done
  setprop persist.logd.size ""
  setprop persist.logd.size.crash ""
  setprop persist.logd.size.system ""
  setprop persist.logd.size.main ""
) &
