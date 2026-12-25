#!/bin/sh
# Signs in to tests/targets/shop in every way, with the real ZAP image and the
# real scope-gateway (`make check-signin`). Several at the same time. All
# happens in an internal network made here: nothing goes out.
#
# usage: check-signin.sh COMMAND, where COMMAND builds the checker in DIR
set -u
dir=$(mktemp -d); chmod 755 "$dir"; id=whisker-signincheck-$$
gateway_sandbox="--read-only --cap-drop ALL --security-opt no-new-privileges:true"
sandbox="--network none $gateway_sandbox --memory 1536m --memory-swap 1536m --cpus 2 --pids-limit 512"
export dir id gateway_sandbox sandbox
clean() {
	docker ps -aq --filter "name=^$id-" | xargs -r docker rm -f >/dev/null 2>&1
	docker volume rm -f "$id-control" "$id-scans" >/dev/null 2>&1
	docker network rm "$id" >/dev/null 2>&1
	rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM
fail() {
	docker logs "$id-gateway" 2>&1 | tail -n 5 >&2
	exit 1
}

DIR=$dir sh -c "$1" || exit 1
mine() { docker run --rm --network none -u "$(id -u):$(id -g)" -v "$dir:/work" --entrypoint /work/check whisker-backend:local "$@"; }
mine prepare /work || fail
docker network create --internal "$id" >/dev/null || fail
# shellcheck disable=SC2086 # they are lists of options
docker run -d --name "$id-app" --network "$id" $gateway_sandbox whisker-target-shop:local >/dev/null || fail
app=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id-app") || fail
# shellcheck disable=SC2086
docker run -d --name "$id-gateway" --network "$id" $gateway_sandbox --add-host "host.docker.internal:$app" \
	-v "$id-control:/run/whisker-control" -v "$id-scans:/run/whisker-scans" --tmpfs /run/whisker-gateway:uid=65532,mode=0700 \
	-v "$dir/stack:/run/whisker-stack:ro" --entrypoint /usr/local/bin/scopegateway whisker-backend:local >/dev/null || fail

# shellcheck disable=SC2016 # each one is run by its own shell
xargs -P "${JOBS:-4}" -L 1 sh -c '
	worker() {
		docker run --rm --network none $gateway_sandbox -v "$dir:/work:ro" -v "$id-control:/run/whisker-control:ro" \
			--entrypoint /work/check whisker-backend:local "$@"
	}
	worker open /work "$1" || exit 1
	docker run --rm --name "$id-$1" $sandbox --tmpfs /tmp:size=402653184,mode=1777,noexec,nosuid,nodev --env-file "$dir/$1.env" \
		--mount "type=volume,src=$id-scans,dst=/scan,readonly,volume-subpath=$2" \
		whisker-zap:local > "$dir/$1.out" 2> "$dir/$1.err"
	worker close "$1" > "$dir/$1.state"' case < "$dir/cases" || fail
docker logs "$id-app" > "$dir/app.log" 2>&1
[ -z "${KEEP:-}" ] || cp -r "$dir" "$KEEP"
mine verify /work || fail
