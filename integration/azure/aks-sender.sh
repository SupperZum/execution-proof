#!/bin/bash
# Run on the controller after installation of all five per-job roles.
set -euo pipefail
job=$2
[[ "$job" =~ ^(accept-[a-z0-9-]{1,30}|aks-[a-f0-9]{28})$ ]]
unit=onb17-outbox@$job.service
session=onb17-pod-session@$job.service
controller=onb17-pod-controller@$job.service
deadline=$((SECONDS + 45))
phase=outbox
bounded() {
    local left=$((deadline - SECONDS))
    ((left > 0)) || return 124
    timeout -k 1 "$left" "$@"
}
ready() {
    local service state pending
    while true; do
        pending=0
        for service in "$@"; do
            state=$(bounded systemctl show --property=ActiveState --value "$service") || return $?
            printf '%s phase=%s service=%s state=%s\n' "$(date -u +%FT%T.%NZ)" "$phase" "$service" "$state"
            case "$state" in
                active) ;;
                activating) pending=1 ;;
                inactive)
                    # A queued start may not have entered ExecStartPre yet.
                    [[ $(bounded systemctl show --property=Job --value "$service") =~ ^[1-9][0-9]* ]] || return 1
                    pending=1 ;;
                *) return 1 ;;
            esac
        done
        ((pending)) || return 0
        sleep 0.2
    done
}
case "$1" in
    start)
        # Reaching the deadline must not discard the last observed unit states.
        trap 'rc=$?; printf "%s phase=%s rc=%d\n" "$(date -u +%FT%T.%NZ)" "$phase" "$rc"; exit "$rc"' EXIT
        bounded systemctl start --no-block "$unit"
        ready "$unit"
        phase=guard
        guard="/run/onb17-activation/$job.json"
        install -d -m 0750 -g onb17-controller /run/onb17-activation
        install -m 0640 -g onb17-controller "${3:?fresh verifier readback required}" "$guard"
        bounded python3 -B /opt/onb17/integration/azure/aks_guard.py "/etc/onb17/controller/$job.json" "$guard"
        phase=session
        bounded systemctl start --no-block "$session"
        ready "$unit" "$session"
        phase=controller
        bounded systemctl start --no-block "$controller"
        ready "$unit" "$session" "$controller"
        ;;
    stop)
        for service in "$session" "$controller"; do
            state=$(systemctl show --property=ActiveState --value "$service")
            [[ "$state" == inactive || "$state" == failed ]]
        done
        runuser -u onb17-controller -- python3 -B /opt/onb17/integration/azure/archive-sender.py \
            "/etc/onb17/outbox/$job.json" --drained
        systemctl stop "$unit"
        [[ $(systemctl show --property=ActiveState --value "$unit") == inactive ]]
        ;;
    *) exit 2 ;;
esac
