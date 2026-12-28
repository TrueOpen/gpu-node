#!/bin/sh
# Every test of the installer in a container without a network, which is removed afterwards: nothing listens on the host.
#   tests/offline.sh <image> <bin dir with cortexd and cortexctl>
# The image needs what the installer would otherwise fetch with apt-get, for example
#   printf 'FROM ubuntu:24.04\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 openssl stunnel4 git iproute2 procps\n' | docker build -t onboarding-test -
# SYS_ADMIN and the AppArmor profile are for the ramfs, which the installer mounts inside the container.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
image=$1 bin=$(CDPATH= cd -- "$2" && pwd)
id=$(${DOCKER:-docker} create --network none --cpus 4 --memory 4g --shm-size 256m --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
	-v "$here:/src:ro" -v "$bin:/bin-dir:ro" -e PYTHONDONTWRITEBYTECODE=1 --entrypoint sh "$image" -c '
	cp -r /src /opt/onboarding && cd /opt/onboarding &&
	python3 -m unittest discover -s tests && tests/e2e_no_gpu.sh /bin-dir')
trap '${DOCKER:-docker} rm -f "$id" >/dev/null' EXIT
trap 'exit 130' INT TERM
code=0
${DOCKER:-docker} start -a "$id" || code=$?
exit "$code"
