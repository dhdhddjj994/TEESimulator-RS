#!/system/bin/sh
# Luna behavior tracer for TEESimulator-RS.
#
# Watches the packages listed in /data/adb/tricky_store/luna_trace.txt (one package
# per line, '#' comments) and injects liblunatrace.so into every running process of
# those packages with the module's own ptrace injector. The injected library logs the
# process behavior to logcat (tag "LunaTrace") and to
# /sdcard/Android/data/<pkg>/files/lunatrace.log.
#
# Usage: luna.sh {start|stop|status|once <package|pid>}

MODDIR=${0%/*}
CONFIG=/data/adb/tricky_store/luna_trace.txt
LIB=$MODDIR/liblunatrace.so
INJECTOR=$MODDIR/inject
PIDFILE=/data/local/tmp/lunatrace_watch.pid
DONEFILE=/data/local/tmp/lunatrace_done
WATCHLOG=/data/local/tmp/lunatrace_watch.log

trace_pid() {
    pid=$1
    [ -z "$pid" ] && return 1
    if grep -qx "$pid" "$DONEFILE" 2>/dev/null; then
        return 0
    fi
    if "$INJECTOR" "$pid" "$LIB" entry >>"$WATCHLOG" 2>&1; then
        echo "$pid" >>"$DONEFILE"
    fi
}

watch_loop() {
    while :; do
        if [ -f "$CONFIG" ]; then
            while read -r pkg; do
                case "$pkg" in
                    ''|'#'*) continue ;;
                esac
                for pid in $(pidof "$pkg" 2>/dev/null); do
                    trace_pid "$pid"
                done
            done <"$CONFIG"
        fi
        sleep 2
    done
}

case "$1" in
    start)
        if [ -f "$PIDFILE" ]; then
            oldpid=$(cat "$PIDFILE" 2>/dev/null)
            if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
                echo "luna_trace: already running (pid $oldpid)"
                exit 0
            fi
        fi
        watch_loop &
        echo $! >"$PIDFILE"
        echo "$(date +%F-%T) luna_trace watcher started (pid $(cat "$PIDFILE"))" >>"$WATCHLOG"
        echo "luna_trace: watcher started (pid $(cat "$PIDFILE"))"
        ;;
    stop)
        if [ -f "$PIDFILE" ]; then
            kill "$(cat "$PIDFILE")" 2>/dev/null
        fi
        rm -f "$PIDFILE"
        echo "luna_trace: stopped"
        ;;
    once)
        case "$2" in
            ''|*[!0-9]*)
                for pid in $(pidof "$2" 2>/dev/null); do
                    trace_pid "$pid"
                done
                ;;
            *)
                trace_pid "$2"
                ;;
        esac
        ;;
    status)
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "luna_trace: running (pid $(cat "$PIDFILE"))"
        else
            echo "luna_trace: not running"
        fi
        ;;
    *)
        echo "usage: $0 {start|stop|status|once <package|pid>}"
        echo "config: $CONFIG (one package per line)"
        exit 1
        ;;
esac
