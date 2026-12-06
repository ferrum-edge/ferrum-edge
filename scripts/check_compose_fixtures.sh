#!/usr/bin/env bash
# Hosted check for the disposable Compose fixtures: each profile renders with
# only its own variables, Mongo and PostgreSQL stay out of default startup and
# refuse a missing password, SQL ports bind loopback only, SQL requires TLS,
# and the SQL TLS fixture's generated passwords (secret files) never reach argv,
# Docker metadata, healthcheck output, or container logs. The sample-stack
# PostgreSQL and Mongo passwords are plain service environment by design. Secrets are compared with bash
# pattern matching only, so the check itself never puts one on argv.
set +x
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true ]]; then
    echo "Run only on a disposable hosted runner." >&2
    exit 1
fi

readonly SQL_DIR="${RUNNER_TEMP:?}/compose-fixture-check/sql"
readonly PG=ferrum-test-pg-tls MYSQL=ferrum-test-mysql-tls
readonly PG_CONN="host=localhost user=ferrum dbname=ferrum connect_timeout=3"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }
compose() {
    docker compose --env-file /dev/null -p ferrum-fixture-check -f docker-compose.yml "$@"
}
pg_sql() { # $1 = extra libpq settings, $2 = query; the password is read inside the container.
    docker exec -e CONN="$PG_CONN $1" -e QUERY="$2" "$PG" sh -c \
        'PGPASSWORD="$(cat /run/secrets/pg-password)" psql "$CONN" -Atqc "$QUERY"' 2>&1
}
mysql_sql() { # $1 = extra client option (or --batch), $2 = query
    docker exec "$MYSQL" mysql --defaults-extra-file=/run/secrets/mysql-client.cnf "$1" \
        --skip-column-names -e "$2" 2>&1
}
cleanup() {
    compose --profile mongodb --profile postgres down --volumes >/dev/null 2>&1 || true
    if [[ -f "$SQL_DIR/.fixture-owned" ]]; then
        bash scripts/setup_db_tls.sh --cleanup "$SQL_DIR" >/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 1' TERM INT

# FERRUM_ADMIN_JWT_SECRET is the only compose-time (`:?`) requirement; this
# placeholder is not a secret. Profile secrets stay unset so every profile must
# render without another profile's variables (issue #7573).
export FERRUM_ADMIN_JWT_SECRET=compose-fixture-check-placeholder-admin-secret
unset POSTGRES_PASSWORD FERRUM_CP_DP_GRPC_JWT_SECRET MONGO_PASSWORD COMPOSE_PROFILES

# --- Profile isolation ----------------------------------------------------------
services="$(compose config --services)"
[[ -z "$services" ]] || fail "Services start without a profile: $services"
expect_profile() { # $1 = profile, $2 = expected services, sorted and space-separated
    local selected
    selected="$(compose --profile "$1" config --services | sort | paste -sd' ' -)" \
        || fail "Profile $1 does not render with only FERRUM_ADMIN_JWT_SECRET set"
    [[ "$selected" == "$2" ]] || fail "Profile $1 selects '$selected', expected '$2'"
}
expect_profile sqlite "ferrum-sqlite"
expect_profile postgres "ferrum-postgres postgres"
expect_profile mongodb "ferrum-mongodb mongodb"
expect_profile cp-dp "ferrum-cp ferrum-dp-1 ferrum-dp-2 postgres"
output="$(compose --profile postgres run --rm --no-deps -T postgres </dev/null 2>&1)" \
    && fail "PostgreSQL started without POSTGRES_PASSWORD"
[[ "$output" == *"Set POSTGRES_PASSWORD"* ]] || fail "PostgreSQL guard did not reject the missing password"
compose --profile postgres down --volumes >/dev/null 2>&1
# The guard must hand off to the image entrypoint: a disposable password starts
# a healthy server that authenticates with it. Connect through the service
# address, not loopback (which the image trusts without a password).
POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export POSTGRES_PASSWORD
compose --profile postgres up -d --wait --wait-timeout 120 postgres >/dev/null 2>&1 \
    || fail "PostgreSQL did not start with a valid password"
pg_service_sql() { # $1 = prefix for the container's own password ("" = correct password)
    docker exec -e PW_PREFIX="$1" ferrum-postgres-db sh -c \
        'PGPASSWORD="$PW_PREFIX$POSTGRES_PASSWORD" psql -h postgres -U ferrum -d ferrum -Atqc "SELECT 1"' 2>&1
}
[[ "$(pg_service_sql "")" == 1 ]] \
    || fail "PostgreSQL did not accept its configured password over the network"
[[ "$(pg_service_sql wrong-)" != 1 ]] \
    || fail "PostgreSQL accepted a wrong password over the network"
compose --profile postgres down --volumes >/dev/null 2>&1
unset POSTGRES_PASSWORD
pass "Each profile renders alone and starts only its own services; PostgreSQL refuses a missing password and starts with one"

# --- Mongo profile boundary ---------------------------------------------------
if grep -qx -e mongodb -e ferrum-mongodb <<<"$services"; then
    fail "Mongo is part of default startup"
fi
for value in "" short-password "contains/a/reserved:character@0123456789"; do
    export MONGO_PASSWORD="$value"
    output="$(compose --profile mongodb run --rm --no-deps -T mongodb </dev/null 2>&1)" \
        && fail "Mongo started with an invalid password"
    [[ "$output" == *"Set MONGO_PASSWORD"* ]] || fail "Mongo guard did not reject the password"
done
MONGO_PASSWORD="$(openssl rand -hex 32)"
compose --profile mongodb up -d --wait --wait-timeout 120 mongodb >/dev/null 2>&1 \
    || fail "Mongo did not start with a valid password"
[[ "$(docker inspect --format '{{json .HostConfig.PortBindings}}' ferrum-mongodb-db)" == "{}" ]] \
    || fail "Mongo publishes a host port"
compose --profile mongodb down --volumes >/dev/null 2>&1
pass "Mongo is opt-in, refuses missing/short/reserved passwords, publishes no port"

# --- SQL TLS fixture ------------------------------------------------------------
mkdir -p "${SQL_DIR%/*}"
bash scripts/setup_db_tls.sh "$SQL_DIR" >/dev/null
bad_modes="$(find "$SQL_DIR" \( -type d ! -perm 700 \) -o \( -type f ! -perm 600 \))"
[[ -z "$bad_modes" ]] || fail "Fixture material is not private: $bad_modes"
for name in "$PG" "$MYSQL"; do
    host_ips="$(docker inspect --format \
        '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostIp}} {{end}}{{end}}' "$name")"
    [[ "$host_ips" == "127.0.0.1 " ]] || fail "$name publishes on '$host_ips'"
done
exposed="$(ss -Hltn | awk '$4 ~ /:(15432|13306)$/ && $4 !~ /^127\.0\.0\.1:/')"
[[ -z "$exposed" ]] || fail "SQL fixture listens beyond loopback: $exposed"
pass "SQL ports bind 127.0.0.1 only; fixture files are 0600 in a 0700 directory"

[[ "$(pg_sql "sslmode=verify-full sslrootcert=/client/ca.crt" "SELECT 1")" == 1 ]] \
    || fail "Verified PostgreSQL TLS query failed"
output="$(pg_sql "sslmode=disable" "SELECT 1")" && fail "PostgreSQL accepted plaintext"
[[ "$output" == *"no encryption"* ]] || fail "PostgreSQL plaintext refusal was not the HBA rule"
[[ "$(mysql_sql --batch "SELECT 1")" == 1 ]] || fail "Verified MySQL TLS query failed"
output="$(mysql_sql --ssl-mode=DISABLED "SELECT 1")" && fail "MySQL accepted plaintext"
[[ "$output" == *"insecure transport"* ]] || fail "MySQL plaintext refusal was not secure transport"
pass "SQL accepts verified TLS and refuses plaintext"

# Hold one authenticated in-container client per database open while argv is sampled.
pg_sql "sslmode=verify-full sslrootcert=/client/ca.crt" "SELECT pg_sleep(30)" >/dev/null &
pg_pid=$!
mysql_sql --batch "SELECT SLEEP(30)" >/dev/null &
mysql_pid=$!
argv=""
for _ in $(seq 1 30); do
    argv="$(ps -eww -o args)"
    grep -Eq '^psql host=localhost .*pg_sleep\(30\)$' <<<"$argv" \
        && grep -Eq '^mysql --defaults-extra-file=.*SLEEP\(30\)$' <<<"$argv" && break
    argv=""
    sleep 0.5
done
[[ -n "$argv" ]] || fail "Live SQL clients were not observed within 15 seconds"
metadata="$(docker inspect "$PG" "$MYSQL")"
logs="$(docker logs "$PG" 2>&1; docker logs "$MYSQL" 2>&1)"
[[ "$metadata" == *'"Healthcheck"'* && "$metadata" == *'"Log"'* ]] \
    || fail "Healthcheck configuration or output is missing from inspect"
for secret_file in pg-password mysql-password mysql-root-password; do
    read -r secret < "$SQL_DIR/$secret_file"
    [[ ${#secret} -ge 32 ]] || fail "Generated $secret_file is too short"
    [[ "$argv" != *"$secret"* ]] || fail "$secret_file appears in process argv"
    [[ "$metadata" != *"$secret"* ]] || fail "$secret_file appears in inspect/healthcheck output"
    [[ "$logs" != *"$secret"* ]] || fail "$secret_file appears in container logs"
done
unset secret
kill "$pg_pid" "$mysql_pid" 2>/dev/null || true
wait "$pg_pid" "$mysql_pid" 2>/dev/null || true
pass "Generated SQL passwords are absent from argv, inspect, healthcheck output and logs"
