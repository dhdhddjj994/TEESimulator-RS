#!/system/bin/sh
MODDIR=${0%/*}
CONFIG_DIR=/data/adb/tricky_store

. "$MODDIR/action_i18n.sh"

confirm() {
    # Sample getevent in 1s bursts; a piped stream block-buffers and misses
    # a single key-press before the timeout.
    deadline=$(( $(date +%s) + 10 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        events=$(/system/bin/timeout 1 /system/bin/getevent -l 2>/dev/null)
        case "$events" in
            *KEY_VOLUMEUP*)   return 0 ;;
            *KEY_VOLUMEDOWN*) return 1 ;;
        esac
    done
    return 1
}

# If a trace list exists, offer to start the tracer from the action menu so no
# terminal is needed. The watcher picks up running target processes within seconds.
if [ -f "$CONFIG_DIR/luna_trace.txt" ]; then
    echo " "
    echo "  🎯 Start Luna behavior tracing now?"
    echo "  🔊  Vol-Up = start tracer"
    echo "  🔉  Vol-Down = skip"
    echo " "
    if confirm; then
        "$MODDIR/luna.sh" restart
        echo "  ✅ Tracer started"
        if [ -s "$CONFIG_DIR/luna_trace.txt" ]; then
            echo "  🎯 Watching:"
            cat "$CONFIG_DIR/luna_trace.txt"
        else
            echo "  ❌ luna_trace.txt missing or empty"
            echo "  Create it with the package name and try again"
        fi
        echo "  Run Luna, then re-open this menu to export"
        exit 0
    fi
fi

# Debug builds ship diag.sh, adding a one-tap log export before the destructive clear-keys action.
if [ -f "$MODDIR/diag.sh" ]; then
    . "$MODDIR/diag.sh"
    echo " "
    echo "  📦 Export diagnostic logs to /sdcard/Download?"
    echo "  🔊  Vol-Up = export logs"
    echo "  🔉  Vol-Down = skip to clear keys"
    echo " "
    if confirm; then
        diag_export
        exit 0
    fi
fi

echo "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ⚠️  $(_msg confirm_header)"
echo "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " "
echo "  $(_msg confirm_warning_1)"
echo "  $(_msg confirm_warning_2)"
echo " "
echo "  🔊  $(_msg confirm_vol_up)"
echo "  🔉  $(_msg confirm_vol_down)"
echo " "

if ! confirm; then
    echo " "
    echo "  ❌ $(_msg confirm_cancelled)"
    exit 0
fi

if [ -d "$CONFIG_DIR/persistent_keys" ]; then
    rm -rf "$CONFIG_DIR/persistent_keys"
    mkdir -p "$CONFIG_DIR/persistent_keys"
    echo " "
    echo "  ✅ $(_msg confirm_cleared)"
else
    echo " "
    echo "  ℹ️  $(_msg confirm_not_found)"
fi
