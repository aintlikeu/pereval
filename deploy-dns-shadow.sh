#!/usr/bin/env bash
# Install only the independent observer. Never restart DNS or nginx from this script.
# Usage: ./deploy-dns-shadow.sh <DNS IPv4> <SSH key> <common-start-unix-seconds>
set -euo pipefail
cd "$(dirname "$0")"
[[ $# == 3 && $1 =~ ^[0-9.]+$ && $3 =~ ^[0-9]{10}$ && -f $2 ]] || {
    echo 'Usage: deploy-dns-shadow.sh DNS_IP SSH_KEY START_EPOCH' >&2
    exit 2
}
host=$1
start=$3
ssh_cmd=(ssh -i "$2" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes
         -o ForwardAgent=no -o ConnectTimeout=8 "root@$host")
stage=$("${ssh_cmd[@]}" 'mktemp -d /var/tmp/pereval-shadow.XXXXXXXX')
[[ $stage =~ ^/var/tmp/pereval-shadow\.[a-zA-Z0-9]+$ ]]
trap '"${ssh_cmd[@]}" "rm -f $stage/dns_shadow.py $stage/pereval-dns-shadow@.service; rmdir $stage" || true' EXIT
COPYFILE_DISABLE=1 tar --format=ustar -cf - -C "$PWD/src" dns_shadow.py \
    -C "$PWD/templates/systemd" pereval-dns-shadow@.service | "${ssh_cmd[@]}" "tar -C $stage -xf -"
"${ssh_cmd[@]}" bash -seu -- "$stage" "$start" "$host" <<'REMOTE'
set -o pipefail
cd "$1"
unit="pereval-dns-shadow@$2.service"
now=$(date +%s)
((now < $2 + 72*3600 && now + 3600 >= $2))
if systemctl is-active --quiet pereval-free-dns; then
    map=/etc/nginx/geoblock/free-policy-map.json
    port=8053
else
    systemctl is-active --quiet pereval-pro-dns
    map=/etc/pereval/pro-policy-map.json
    port=8057
fi
if [[ -n $(systemctl list-units 'pereval-dns-shadow@*' --no-legend --state=active,activating) ]]; then
    echo "An observer is already running" >&2
    exit 1
fi
lib=/usr/local/lib/pereval
python3 -I -B dns_shadow.py --help >/dev/null
curl -fsS --max-time 3 "http://127.0.0.1:$port/metrics.json" |
    python3 -c 'import json,sys
m=json.load(open(sys.argv[1]))
s=json.load(sys.stdin)
assert m["dns_ip"] == sys.argv[2] and s["tier"] == m["tier"]
assert len(s["health"]["probes"]) == len(m["workers"]) and "acl" in s
' "$map" "$3"
install -m 0644 "$map" "$lib/shadow-policy.json"
install -m 0644 dns_shadow.py "$lib/dns_shadow.py"
systemd-analyze verify ./pereval-dns-shadow@.service
install -m 0644 pereval-dns-shadow@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now "$unit"
systemctl is-active "$unit"
echo "$unit, UTC end $(date -u -d "@$(($2+72*3600))" --iso-8601=seconds)"
REMOTE
