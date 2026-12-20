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

log() {
    echo "$(date +%F-%T) $*" >>"$WATCHLOG"
}

trace_pid() {
    pid=$1
    [ -z "$pid" ] && return 1
    if grep -qx "$pid" "$DONEFILE" 2>/dev/null; then
        return 0
    fi
    log "inject liblunatrace.so -> pid $pid"
    if "$INJECTOR" "$pid" "$LIB" entry >>"$WATCHLOG" 2>&1; then
        echo "$pid" >>"$DONEFILE"
        log "inject ok: pid $pid"
    else
        log "inject failed: pid $pid"
    fi
}

find_pids() {
    pkg=$1
    pids=$(pidof "$pkg" 2>/dev/null)
    if [ -n "$pids" ]; then
        echo "$pids"
        return 0
    fi
    # pidof fallback: scan /proc cmdline arg0 for the exact package name.
    for d in /proc/[0-9]*; do
        pid=${d#/proc/}
        [ "$pid" = "$$" ] && continue
        cmd=$(tr '\0' ' ' <"$d/cmdline" 2>/dev/null)
        case "$cmd" in
            "$pkg"|"$pkg "*) echo "$pid" ;;
        esac
    done
}

watch_loop() {
    while :; do
        if [ -f "$CONFIG" ]; then
            while read pkg; do
                case "$pkg" in
                    ''|'#'*) continue ;;
                esac
                for pid in $(find_pids "$pkg"); do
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
            # Only trust the pidfile if that pid really is our watcher; pids are
            # reused after a reboot, so kill -0 alone would false-positive.
            if [ -n "$oldpid" ] && grep -q 'luna.sh' "/proc/$oldpid/cmdline" 2>/dev/null; then
                echo "luna_trace: already running (pid $oldpid)"
                exit 0
            fi
        fi
        rm -f "$PIDFILE"
        watch_loop &
        echo $! >"$PIDFILE"
        log "watcher started (pid $(cat "$PIDFILE"))"
        if [ -s "$CONFIG" ]; then
            log "watching: $(cat "$CONFIG" | tr '\n' ' ')"
        else
            log "config missing or empty: $CONFIG"
        fi
        echo "luna_trace: watcher started (pid $(cat "$PIDFILE"))"
        ;;
    restart)
        "$0" stop
        "$0" start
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
                for pid in $(find_pids "$2"); do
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
