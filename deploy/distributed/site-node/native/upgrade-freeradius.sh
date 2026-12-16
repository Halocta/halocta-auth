#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
cd /tmp/halocta-radius
# Only replace already-installed packages. Keep the deployment's configuration
# links and exclude developer packages that were not part of the site runtime.
packages=()
while read -r name; do
    [[ $name == freeradius* || $name == libfreeradius* ]] || continue
    name=${name%%:*}
    candidates=("${name}_3.2.11+git_"*.deb)
    [[ ${#candidates[@]} -eq 1 && -s ${candidates[0]} ]]
    packages+=("./${candidates[0]}")
done < <(dpkg-query -W -f='${binary:Package}\n')
(( ${#packages[@]} > 0 ))
apt-get -o Dpkg::Options::=--force-confold --no-remove install -y --no-install-recommends "${packages[@]}"
dpkg-query -W -f='${Package} ${Version}\n' | awk '$1 ~ /^(lib)?freeradius/ && $2 != "3.2.11+git" {exit 1}'
freeradius -v | grep -F 'Version 3.2.11'
