#!/usr/bin/env bash
# e2e: prove that the pinned upstream-Git oracle fails closed on pin, input,
# version, user-configuration, and sandbox-boundary violations.
#
# These tests use a fake Git plus a fake Bubblewrap launcher only to validate
# harness mechanics. They are not upstream-Git conformance evidence.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=../../lib.sh
. "${SCRIPT_DIR}/../../lib.sh"

ORACLE="${SCRIPT_DIR}/../../oracle/oracle.sh"
TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fgit-oracle-selftest.XXXXXXXX")"

fge_init oracle-selftest
fge_kind pinned-oracle
fge_cleanup_register rm -rf -- "${TEST_ROOT}"

expect_exit() {
    local acceptance_id="$1"
    local expected="$2"
    local description="$3"
    local actual=0

    shift 3
    set +e
    "$@" >"${TEST_ROOT}/${acceptance_id}.stdout" 2>"${TEST_ROOT}/${acceptance_id}.stderr"
    actual=$?
    set -e
    fge_assert_exit "${acceptance_id}" "${expected}" "${actual}" "${description}"
}

expect_file_contains() {
    local acceptance_id="$1"
    local needle="$2"
    local file="$3"
    local description="$4"

    if grep -F --quiet -- "${needle}" "${file}"; then
        fge_pass "${acceptance_id}" "${description}"
    else
        fge_fail "${acceptance_id}" "${description}: missing ${needle} in ${file}"
    fi
}

write_fake_receipt() {
    local binary_sha256="$1"
    cat > "${TEST_ROOT}/oracle-root/installs/testgit/receipt.tsv" <<EOF
schema_version=1
id=testgit
version=1.0.0
tag=v1.0.0
commit=1111111111111111111111111111111111111111
source_url=https://www.kernel.org/pub/software/scm/git/git-1.0.0.tar.xz
source_sha256=0000000000000000000000000000000000000000000000000000000000000000
binary_relative_path=bin/git
binary_sha256=${binary_sha256}
version_line=git version 1.0.0
build_flags=NO_TCLTK=YesPlease;NO_GETTEXT=YesPlease
EOF
}

mkdir -p \
    "${TEST_ROOT}/bin" \
    "${TEST_ROOT}/user-home" \
    "${TEST_ROOT}/oracle-root/installs/testgit/bin" \
    "${TEST_ROOT}/oracle-root/installs/testgit/libexec/git-core"
{
    printf '%s\n' '# fgit-git-oracle-pins-v1'
    printf '%s\n' '# id version tag commit source_url source_sha256 archive_name'
    printf 'testgit\t1.0.0\tv1.0.0\t1111111111111111111111111111111111111111\thttps://www.kernel.org/pub/software/scm/git/git-1.0.0.tar.xz\t0000000000000000000000000000000000000000000000000000000000000000\tgit-1.0.0.tar.xz\n'
} > "${TEST_ROOT}/pins.tsv"
cat > "${TEST_ROOT}/oracle-root/installs/testgit/bin/git" <<'EOF'
#!/bin/sh
if [ "$1" = "--version" ]; then
    printf 'git version 1.0.0\n'
    exit 0
fi
if [ "$1" = "emit" ]; then
    [ "${HOME}" = /home/oracle ] || exit 31
    [ "${GIT_CONFIG_NOSYSTEM}" = 1 ] || exit 32
    [ "${GIT_CONFIG_GLOBAL}" = /dev/null ] || exit 33
    [ "${GIT_CONFIG_COUNT}" = 2 ] || exit 34
    [ "${GIT_CONFIG_KEY_0}" = core.hooksPath ] || exit 35
    [ "${GIT_CONFIG_VALUE_0}" = /home/oracle/empty-hooks ] || exit 36
    [ "${GIT_CONFIG_KEY_1}" = credential.helper ] || exit 37
    [ "${GIT_CONFIG_VALUE_1}" = "" ] || exit 38
    [ "${GIT_ASKPASS}" = /bin/false ] || exit 39
    [ "${GIT_TERMINAL_PROMPT}" = 0 ] || exit 40
    printf 'stable stdout\n'
    printf 'stable stderr\n' >&2
    exit 0
fi
if [ "$1" = "-c" ]; then
    [ "$2" = "protocol.version=1" ] || exit 52
    [ "${GIT_ALLOW_PROTOCOL}" = git ] || exit 53
    shift 2
    if [ "$1" = "ls-remote" ]; then
        [ "$2" = "--tags" ] || exit 54
        [ "$3" = "git://127.0.0.1:9418/11111111111111111111111111111111.git" ] || exit 55
        [ "$#" -eq 3 ] || exit 56
        printf 'loopback tag refs accepted\n'
        exit 0
    fi
    if [ "$1" = "clone" ]; then
        [ "$2" = "-q" ] || exit 57
        [ "$3" = "--no-local" ] || exit 58
        [ "$4" = "git://127.0.0.1:9418/11111111111111111111111111111111.git" ] || exit 59
        [ "$5" = "loopback-clone-v1" ] || exit 60
        [ "$#" -eq 5 ] || exit 61
        printf 'loopback v1 clone accepted\n'
        exit 0
    fi
    exit 62
fi
if [ "$1" = "clone" ]; then
    [ "${GIT_ALLOW_PROTOCOL}" = git ] || exit 41
    [ "$2" = "--no-local" ] || exit 42
    [ "$3" = "git://127.0.0.1:9418/11111111111111111111111111111111.git" ] || exit 43
    [ "$4" = "loopback-clone" ] || exit 44
    printf 'loopback clone accepted\n'
    exit 0
fi
if [ "$1" = "push" ]; then
    [ "${GIT_ALLOW_PROTOCOL}" = git ] || exit 45
    [ "$2" = "--porcelain" ] || exit 46
    [ "$3" = "--atomic" ] || exit 47
    [ "$4" = "git://127.0.0.1:9418/11111111111111111111111111111111.git" ] || exit 48
    [ "$5" = "+refs/heads/topic:refs/heads/topic" ] || exit 49
    [ "$6" = ":refs/tags/old" ] || exit 50
    [ "$#" -eq 6 ] || exit 51
    printf 'loopback push accepted\n'
    exit 0
fi
printf 'unexpected fake git invocation\n' >&2
exit 2
EOF
chmod 700 "${TEST_ROOT}/oracle-root/installs/testgit/bin/git"

FAKE_GIT="${TEST_ROOT}/oracle-root/installs/testgit/bin/git"
cp -p -- "${FAKE_GIT}" "${TEST_ROOT}/valid-git"
read -r FAKE_HASH _ < <(sha256sum "${FAKE_GIT}")
write_fake_receipt "${FAKE_HASH}"

cat > "${TEST_ROOT}/bin/bwrap" <<'EOF'
#!/bin/sh
clearenv=false
sandbox_home=''
sandbox_path=''
config_nosystem=''
config_global=''
config_count=''
config_key_0=''
config_value_0=''
config_key_1=''
config_value_1=''
askpass=''
terminal_prompt=''
allowed_protocol=''

while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    printf '%s\n' "$1" >> "${FGIT_ORACLE_BWRAP_LOG}"
    case "$1" in
        --clearenv)
            clearenv=true
            ;;
        --setenv)
            shift
            [ "$#" -ge 2 ] || exit 95
            key=$1
            printf '%s\n' "$key" >> "${FGIT_ORACLE_BWRAP_LOG}"
            shift
            value=$1
            printf '%s\n' "$value" >> "${FGIT_ORACLE_BWRAP_LOG}"
            case "$key" in
                HOME) sandbox_home=$value ;;
                PATH) sandbox_path=$value ;;
                GIT_CONFIG_NOSYSTEM) config_nosystem=$value ;;
                GIT_CONFIG_GLOBAL) config_global=$value ;;
                GIT_CONFIG_COUNT) config_count=$value ;;
                GIT_CONFIG_KEY_0) config_key_0=$value ;;
                GIT_CONFIG_VALUE_0) config_value_0=$value ;;
                GIT_CONFIG_KEY_1) config_key_1=$value ;;
                GIT_CONFIG_VALUE_1) config_value_1=$value ;;
                GIT_ASKPASS) askpass=$value ;;
                GIT_TERMINAL_PROMPT) terminal_prompt=$value ;;
                GIT_ALLOW_PROTOCOL) allowed_protocol=$value ;;
            esac
            ;;
    esac
    shift
done

[ "$#" -gt 0 ] || exit 97
shift
if [ "$1" = /usr/bin/true ]; then
    exit 0
fi
if [ "$1" = /oracle/bin/git ]; then
    [ "$clearenv" = true ] || exit 96
    shift
    exec env -i \
        "HOME=${sandbox_home}" \
        "PATH=${sandbox_path}" \
        "GIT_CONFIG_NOSYSTEM=${config_nosystem}" \
        "GIT_CONFIG_GLOBAL=${config_global}" \
        "GIT_CONFIG_COUNT=${config_count}" \
        "GIT_CONFIG_KEY_0=${config_key_0}" \
        "GIT_CONFIG_VALUE_0=${config_value_0}" \
        "GIT_CONFIG_KEY_1=${config_key_1}" \
        "GIT_CONFIG_VALUE_1=${config_value_1}" \
        "GIT_ASKPASS=${askpass}" \
        "GIT_TERMINAL_PROMPT=${terminal_prompt}" \
        "GIT_ALLOW_PROTOCOL=${allowed_protocol}" \
        "${FGIT_ORACLE_FAKE_GIT}" "$@"
fi
exit 98
EOF
chmod 700 "${TEST_ROOT}/bin/bwrap"

printf '[credential]\n\thelper = hostile-helper\n' > "${TEST_ROOT}/user-home/.gitconfig"
export FGIT_ORACLE_ROOT="${TEST_ROOT}/oracle-root"
export FGIT_ORACLE_PIN_MANIFEST="${TEST_ROOT}/pins.tsv"
export FGIT_ORACLE_BWRAP_LOG="${TEST_ROOT}/bwrap.log"
export FGIT_ORACLE_FAKE_GIT="${FAKE_GIT}"
export HOME="${TEST_ROOT}/user-home"
export GIT_CONFIG_GLOBAL="${TEST_ROOT}/user-home/.gitconfig"
ln -s "${BASH}" "${TEST_ROOT}/bin/bash"
if command -v sha256sum >/dev/null 2>&1; then
    ln -s "$(command -v sha256sum)" "${TEST_ROOT}/bin/sha256sum"
fi
export PATH="${TEST_ROOT}/bin:/usr/bin:/bin"

fge_phase action
expect_exit FG-000B-ORACLE-001 64 "unpinned Git identity is refused" "${ORACLE}" verify unknown-git
expect_exit FG-000B-ORACLE-002 69 "missing source archive reports UNAVAILABLE" "${ORACLE}" build testgit
expect_exit FG-000B-ORACLE-046 64 "invalid root remains a configuration refusal during verification" \
    env FGIT_ORACLE_ROOT=/ "${ORACLE}" verify testgit
expect_exit FG-000B-ORACLE-047 64 "invalid root refuses before selecting an archive or starting a build" \
    env FGIT_ORACLE_ROOT=/ "${ORACLE}" build testgit
expect_file_contains FG-000B-ORACLE-049 FGIT_ORACLE_CONFIG \
    "${TEST_ROOT}/FG-000B-ORACLE-046.stderr" "invalid root retains its configuration diagnostic"
NORMALIZED_FS_ROOT=/tmp/..
if [[ -L /tmp ]]; then
    NORMALIZED_FS_ROOT=/usr/..
fi
expect_exit FG-000B-ORACLE-050 64 "normalized filesystem root is refused" \
    env FGIT_ORACLE_ROOT="${NORMALIZED_FS_ROOT}" "${ORACLE}" verify testgit
ln -s / "${TEST_ROOT}/filesystem-root"
expect_exit FG-000B-ORACLE-051 64 "aliased filesystem root is refused" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/filesystem-root" "${ORACLE}" verify testgit
printf 'private root fixture\n' > "${TEST_ROOT}/regular-root"
expect_exit FG-000B-ORACLE-052 64 "a regular file cannot be an oracle root" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/regular-root" "${ORACLE}" verify testgit
# Copy the real command and its library into a synthetic source layout. This
# tests pre-creation source exclusion without touching the actual checkout.
SHADOW_REPO="${TEST_ROOT}/shadow-repository"
mkdir -p "${SHADOW_REPO}/scripts/e2e/oracle"
cp -- "${ORACLE}" "${SHADOW_REPO}/scripts/e2e/oracle/oracle.sh"
cp -- "${SCRIPT_DIR}/../../lib.sh" "${SHADOW_REPO}/scripts/e2e/lib.sh"
ln -s "${SHADOW_REPO}" "${TEST_ROOT}/source-alias"
expect_exit FG-000B-ORACLE-053 64 "source alias refuses before root initialization" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/source-alias/new-oracle" "${SHADOW_REPO}/scripts/e2e/oracle/oracle.sh" verify testgit
fge_assert_cmd FG-000B-ORACLE-054 'refused source alias creates no directory in the synthetic checkout' \
    test ! -e "${SHADOW_REPO}/new-oracle"
expect_exit FG-000B-ORACLE-057 69 "an inaccessible parent reports root initialization failure" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/regular-root/child" "${ORACLE}" verify testgit
expect_file_contains FG-000B-ORACLE-058 'FGIT_ORACLE_UNAVAILABLE: cannot create oracle root' \
    "${TEST_ROOT}/FG-000B-ORACLE-057.stderr" "root initialization failure is not a missing-installation diagnostic"
expect_exit FG-000B-ORACLE-061 64 "a root ending in LF is refused without trimming it" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/raw-root"$'\n' "${ORACLE}" verify testgit
fge_assert_cmd FG-000B-ORACLE-062 'LF refusal creates no directory at the unselected trimmed path' \
    test ! -e "${TEST_ROOT}/raw-root"
ln -s "${TEST_ROOT}/resolved-root"$'\n' "${TEST_ROOT}/resolved-root-alias"
expect_exit FG-000B-ORACLE-063 64 "an alias resolving to a root ending in LF is refused" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/resolved-root-alias" "${ORACLE}" verify testgit
fge_assert_cmd FG-000B-ORACLE-064 'resolved LF refusal creates no directory at the trimmed target' \
    test ! -e "${TEST_ROOT}/resolved-root"
expect_exit FG-000B-ORACLE-065 64 "a root containing CR is refused before creation" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/cr-root"$'\r' "${ORACLE}" verify testgit
fge_assert_cmd FG-000B-ORACLE-066 'CR refusal leaves the selected path absent' \
    test ! -e "${TEST_ROOT}/cr-root"$'\r'

printf '#!/bin/sh\nprintf "git version 9.9.9\\n"\n' > "${FAKE_GIT}"
chmod 700 "${FAKE_GIT}"
read -r WRONG_HASH _ < <(sha256sum "${FAKE_GIT}")
write_fake_receipt "${WRONG_HASH}"
expect_exit FG-000B-ORACLE-003 64 "wrong installed Git version is refused" "${ORACLE}" verify testgit
cp -p -- "${TEST_ROOT}/valid-git" "${FAKE_GIT}"
read -r FAKE_HASH _ < <(sha256sum "${FAKE_GIT}")
write_fake_receipt "${FAKE_HASH}"

mkdir -p "${TEST_ROOT}/safe-parent"
cp -a -- "${TEST_ROOT}/oracle-root" "${TEST_ROOT}/safe-parent/oracle-root"
ln -s "${TEST_ROOT}/safe-parent" "${TEST_ROOT}/safe-parent-alias"
SAFE_CANONICAL_PARENT="$(cd "${TEST_ROOT}/safe-parent" && pwd -P)"
expect_exit FG-000B-ORACLE-055 0 "external parent aliases and normalized components remain permitted" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/safe-parent-alias/./oracle-root/../oracle-root" "${ORACLE}" create-run testgit permitted-root
expect_file_contains FG-000B-ORACLE-056 "${SAFE_CANONICAL_PARENT}/oracle-root/runs/" \
    "${TEST_ROOT}/FG-000B-ORACLE-055.stdout" "permitted alias reports its canonical run path"
cp -a -- "${TEST_ROOT}/oracle-root" "${TEST_ROOT}/space λ cache"
expect_exit FG-000B-ORACLE-067 0 "space and Unicode root bytes remain permitted" \
    env FGIT_ORACLE_ROOT="${TEST_ROOT}/space λ cache" "${ORACLE}" create-run testgit exact-bytes
expect_file_contains FG-000B-ORACLE-068 'space λ cache/runs/' \
    "${TEST_ROOT}/FG-000B-ORACLE-067.stdout" "permitted root bytes survive the run path"
mkdir -p "${TEST_ROOT}/no-realpath-bin"
for required_command in bash dirname mkdir sha256sum bwrap env; do
    required_path="$(command -v "${required_command}")"
    ln -s "${required_path}" "${TEST_ROOT}/no-realpath-bin/${required_command}"
done
expect_exit FG-000B-ORACLE-059 69 "missing physical path resolver fails closed" \
    env PATH="${TEST_ROOT}/no-realpath-bin" "${ORACLE}" verify testgit
expect_file_contains FG-000B-ORACLE-060 'required command is unavailable: realpath' \
    "${TEST_ROOT}/FG-000B-ORACLE-059.stderr" "resolver absence has its own diagnostic"

mkdir -p "${TEST_ROOT}/no-bwrap-bin"
for required_command in bash dirname mkdir sha256sum realpath; do
    required_path="$(command -v "${required_command}")"
    ln -s "${required_path}" "${TEST_ROOT}/no-bwrap-bin/${required_command}"
done
export PATH="${TEST_ROOT}/no-bwrap-bin"
expect_exit FG-000B-ORACLE-012 69 "missing Bubblewrap reports typed UNAVAILABLE without an unsandboxed fallback" \
    "${ORACLE}" verify testgit
export PATH="${TEST_ROOT}/bin:/usr/bin:/bin"

RUN_DIRECTORY="$("${ORACLE}" create-run testgit reproducible)"
expect_exit FG-000B-ORACLE-048 64 "capture propagates an invalid root before creating a transcript" \
    env FGIT_ORACLE_ROOT=/ "${ORACLE}" capture testgit "${RUN_DIRECTORY}" . invalid-root -- emit
expect_exit FG-000B-ORACLE-004 64 "sandbox path-steering argument is refused" \
    "${ORACLE}" capture testgit "${RUN_DIRECTORY}" . escape -- --git-dir=/etc
# frankengit-mey1: global options before the subcommand stay refused, and so
# does an escape after it; the subcommand's own -p is permitted.
expect_exit FG-000B-ORACLE-029 64 "a global option before the subcommand is refused (-p pages)" \
    "${ORACLE}" capture testgit "${RUN_DIRECTORY}" . global-p -- -p emit
expect_exit FG-000B-ORACLE-030 64 "global -c configuration before the subcommand is refused" \
    "${ORACLE}" capture testgit "${RUN_DIRECTORY}" . global-c -- -c core.pager=cat emit
expect_exit FG-000B-ORACLE-031 64 "an absolute path after the subcommand is still refused" \
    "${ORACLE}" capture testgit "${RUN_DIRECTORY}" . absolute -- emit /etc/passwd
expect_exit FG-000B-ORACLE-032 0 "a subcommand's own -p (merge-file -p prints) is permitted" \
    "${ORACLE}" capture testgit "${RUN_DIRECTORY}" . subcommand-p -- emit -p
expect_exit FG-000B-ORACLE-013 64 "loopback mode refuses a non-loopback endpoint before Git starts" \
    "${ORACLE}" clone-loopback testgit "${RUN_DIRECTORY}" nonloopback 192.0.2.1:9418 \
      /11111111111111111111111111111111.git loopback-clone
"${ORACLE}" capture testgit "${RUN_DIRECTORY}" . first -- emit >/dev/null
FIRST_CAPTURE_EXIT=$?
fge_assert_exit FG-000B-ORACLE-005 0 "${FIRST_CAPTURE_EXIT}" "permitted oracle command captures exact bytes"
"${ORACLE}" capture testgit "${RUN_DIRECTORY}" . second -- emit >/dev/null
SECOND_CAPTURE_EXIT=$?
fge_assert_exit FG-000B-ORACLE-006 0 "${SECOND_CAPTURE_EXIT}" "near-identical permitted oracle command is not refused"
"${ORACLE}" compare "${RUN_DIRECTORY}/transcripts/first" "${RUN_DIRECTORY}/transcripts/second" byte_equal > "${TEST_ROOT}/verdict.json"
"${ORACLE}" clone-loopback testgit "${RUN_DIRECTORY}" loopback 127.0.0.1:9418 \
  /11111111111111111111111111111111.git loopback-clone >/dev/null
LOOPBACK_CAPTURE_EXIT=$?

# push-loopback: every refusal below differs from the permitted twin at the end
# in exactly one argument.
mkdir -p "${RUN_DIRECTORY}/work/pushsrc"
PUSH_REPO=/11111111111111111111111111111111.git
expect_exit FG-000B-ORACLE-020 64 "loopback push refuses a non-loopback endpoint before Git starts" \
    "${ORACLE}" push-loopback testgit "${RUN_DIRECTORY}" push-remote 192.0.2.1:9418 "${PUSH_REPO}" pushsrc atomic \
      +refs/heads/topic:refs/heads/topic :refs/tags/old
expect_exit FG-000B-ORACLE-021 64 "loopback push refuses a renaming refspec" \
    "${ORACLE}" push-loopback testgit "${RUN_DIRECTORY}" push-rename 127.0.0.1:9418 "${PUSH_REPO}" pushsrc atomic \
      +refs/heads/topic:refs/heads/other :refs/tags/old
expect_exit FG-000B-ORACLE-022 64 "loopback push refuses a path-escaping ref name" \
    "${ORACLE}" push-loopback testgit "${RUN_DIRECTORY}" push-escape 127.0.0.1:9418 "${PUSH_REPO}" pushsrc atomic \
      +refs/heads/a/../b:refs/heads/a/../b :refs/tags/old
expect_exit FG-000B-ORACLE-023 64 "loopback push refuses an unknown mode" \
    "${ORACLE}" push-loopback testgit "${RUN_DIRECTORY}" push-mode 127.0.0.1:9418 "${PUSH_REPO}" pushsrc force \
      +refs/heads/topic:refs/heads/topic :refs/tags/old
expect_exit FG-000B-ORACLE-024 64 "loopback push refuses refs outside refs/heads and refs/tags" \
    "${ORACLE}" push-loopback testgit "${RUN_DIRECTORY}" push-namespace 127.0.0.1:9418 "${PUSH_REPO}" pushsrc atomic \
      +refs/notes/topic:refs/notes/topic :refs/tags/old
expect_exit FG-000B-ORACLE-025 64 "loopback fetch refuses an unknown protocol version" \
    "${ORACLE}" fetch-loopback testgit "${RUN_DIRECTORY}" fetch-v3 127.0.0.1:9418 "${PUSH_REPO}" pushsrc v3 \
      'refs/heads/*:refs/remotes/origin/*'
expect_exit FG-000B-ORACLE-069 64 "loopback fetch refuses a caller-supplied Git option as its tag mode" \
    "${ORACLE}" fetch-loopback testgit "${RUN_DIRECTORY}" fetch-option 127.0.0.1:9418 "${PUSH_REPO}" pushsrc v1 \
      'refs/heads/*:refs/remotes/origin/*' --upload-pack=/bin/false
"${ORACLE}" push-loopback testgit "${RUN_DIRECTORY}" push-permitted 127.0.0.1:9418 "${PUSH_REPO}" pushsrc atomic \
  +refs/heads/topic:refs/heads/topic :refs/tags/old >/dev/null
PUSH_CAPTURE_EXIT=$?

# Fixed protocol-v1 tag clients have the same closed endpoint/path policy.
expect_exit FG-000B-ORACLE-033 64 "tag listing refuses a non-loopback endpoint" \
    "${ORACLE}" ls-remote-tags-loopback testgit "${RUN_DIRECTORY}" tags-remote 192.0.2.1:9418 "${PUSH_REPO}"
expect_exit FG-000B-ORACLE-034 64 "tag listing refuses an escaping repository path" \
    "${ORACLE}" ls-remote-tags-loopback testgit "${RUN_DIRECTORY}" tags-path 127.0.0.1:9418 /../escape.git
expect_exit FG-000B-ORACLE-035 64 "tag listing refuses caller-supplied Git options" \
    "${ORACLE}" ls-remote-tags-loopback testgit "${RUN_DIRECTORY}" tags-options 127.0.0.1:9418 "${PUSH_REPO}" --upload-pack=/bin/false
expect_exit FG-000B-ORACLE-036 64 "tag listing refuses an unpinned identity" \
    "${ORACLE}" ls-remote-tags-loopback unknown-git "${RUN_DIRECTORY}" tags-pin 127.0.0.1:9418 "${PUSH_REPO}"
expect_exit FG-000B-ORACLE-037 0 "tag listing uses exactly the permitted v1 ls-remote invocation" \
    "${ORACLE}" ls-remote-tags-loopback testgit "${RUN_DIRECTORY}" tags-permitted 127.0.0.1:9418 "${PUSH_REPO}"
expect_exit FG-000B-ORACLE-038 64 "tag listing never overwrites an existing transcript" \
    "${ORACLE}" ls-remote-tags-loopback testgit "${RUN_DIRECTORY}" tags-permitted 127.0.0.1:9418 "${PUSH_REPO}"
expect_exit FG-000B-ORACLE-039 64 "v1 clone refuses a non-loopback endpoint" \
    "${ORACLE}" clone-v1-loopback testgit "${RUN_DIRECTORY}" clone-v1-remote 192.0.2.1:9418 "${PUSH_REPO}" loopback-clone-v1
expect_exit FG-000B-ORACLE-040 64 "v1 clone refuses an escaping destination" \
    "${ORACLE}" clone-v1-loopback testgit "${RUN_DIRECTORY}" clone-v1-path 127.0.0.1:9418 "${PUSH_REPO}" ../escape
expect_exit FG-000B-ORACLE-041 0 "v1 clone fixes protocol and arguments while preserving the old clone mode" \
    "${ORACLE}" clone-v1-loopback testgit "${RUN_DIRECTORY}" clone-v1-permitted 127.0.0.1:9418 "${PUSH_REPO}" loopback-clone-v1
expect_file_contains FG-000B-ORACLE-042 'protocol_version=1' \
    "${RUN_DIRECTORY}/transcripts/clone-v1-permitted/receipt.tsv" "v1 clone receipt binds its selected protocol"
expect_file_contains FG-000B-ORACLE-043 'protocol_version=1' \
    "${RUN_DIRECTORY}/transcripts/tags-permitted/receipt.tsv" "tag listing receipt binds its selected protocol"
expect_file_contains FG-000B-ORACLE-044 'operation=ls-remote-tags' \
    "${RUN_DIRECTORY}/transcripts/tags-permitted/receipt.tsv" "tag listing receipt binds its fixed operation"
fge_assert_cmd FG-000B-ORACLE-045 'refused tag endpoint creates no transcript' \
    test ! -e "${RUN_DIRECTORY}/transcripts/tags-remote"

fge_phase assert
expect_file_contains FG-000B-ORACLE-007 '"classification":"byte_equal"' "${TEST_ROOT}/verdict.json" "identical transcripts receive a byte-equal NDJSON verdict"
expect_file_contains FG-000B-ORACLE-008 --clearenv "${FGIT_ORACLE_BWRAP_LOG}" "Bubblewrap clears inherited environment"
expect_file_contains FG-000B-ORACLE-009 GIT_CONFIG_GLOBAL "${FGIT_ORACLE_BWRAP_LOG}" "oracle explicitly disables the caller global config"
expect_file_contains FG-000B-ORACLE-010 credential.helper "${FGIT_ORACLE_BWRAP_LOG}" "oracle disables credential helpers at command scope"
fge_assert_exit FG-000B-ORACLE-014 0 "${LOOPBACK_CAPTURE_EXIT}" "bounded loopback clone mode accepts only its fixed Git invocation"
expect_file_contains FG-000B-ORACLE-015 --share-net "${FGIT_ORACLE_BWRAP_LOG}" "loopback mode opts into the host loopback network namespace"
expect_file_contains FG-000B-ORACLE-016 'GIT_ALLOW_PROTOCOL' "${FGIT_ORACLE_BWRAP_LOG}" "loopback mode declares its transport allowlist"
expect_file_contains FG-000B-ORACLE-017 'network_profile=loopback-git-only' "${RUN_DIRECTORY}/transcripts/loopback/receipt.tsv" "loopback transcript records the constrained network profile"
expect_file_contains FG-000B-ORACLE-018 'allowed_endpoint=127.0.0.1:9418' "${RUN_DIRECTORY}/transcripts/loopback/receipt.tsv" "loopback transcript binds the single allowed endpoint"
expect_file_contains FG-000B-ORACLE-019 'oracle_id=testgit' "${RUN_DIRECTORY}/transcripts/loopback/receipt.tsv" "loopback transcript binds the pinned Git identity"
fge_assert_exit FG-000B-ORACLE-026 0 "${PUSH_CAPTURE_EXIT}" "bounded loopback push accepts its fixed atomic porcelain invocation"
expect_file_contains FG-000B-ORACLE-027 'refspecs=+refs/heads/topic:refs/heads/topic :refs/tags/old' \
  "${RUN_DIRECTORY}/transcripts/push-permitted/receipt.tsv" "loopback push transcript binds its exact refspecs"
expect_file_contains FG-000B-ORACLE-028 'network_profile=loopback-git-only' \
  "${RUN_DIRECTORY}/transcripts/push-permitted/receipt.tsv" "loopback push transcript records the constrained network profile"
if grep -F --quiet -- "${HOME}" "${FGIT_ORACLE_BWRAP_LOG}"; then
    fge_fail FG-000B-ORACLE-011 "user HOME leaked into the Bubblewrap invocation"
else
    fge_pass FG-000B-ORACLE-011 "user HOME is absent from the Bubblewrap invocation"
fi
VERDICT_ARTIFACT="$(fge_artifact_path oracle-verdict.json)"
cp -- "${TEST_ROOT}/verdict.json" "${VERDICT_ARTIFACT}"
fge_artifact "${VERDICT_ARTIFACT}" oracle-verdict
