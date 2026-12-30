#!/bin/sh
# VorPilot kubectl setup for macOS, Linux and WSL.
#
#   curl -fsSL __VORPILOT_HUB__/kube/-/setup.sh | sh                        # add to your kubeconfig
#   curl -fsSL __VORPILOT_HUB__/kube/-/setup.sh | sh -s -- --download-only  # only save this hub's file
#   curl -fsSL __VORPILOT_HUB__/kube/-/setup.sh | sh -s -- --remove         # take it all away again
#   curl -fsSL __VORPILOT_HUB__/kube/-/setup.sh | sh -s -- --reuse-token    # keep the earlier run's token
#
# (or VORPILOT_SETUP=merge|download|remove and VORPILOT_REUSE_TOKEN=1 in the
# environment; an option wins).
#
# Gets a kubeconfig for the clusters you may reach through this VorPilot hub
# and adds them to your kubeconfig:
#   1. It makes a new token on this machine, opens VorPilot in your browser to
#      approve it, and waits: the page shows who is signed in, so every run can
#      choose the user kubectl acts as. The secret does not pass through the
#      browser: the page gets its hash, and the hub, which sees the secret with
#      each request as any API server does, stores only that hash. With
#      --reuse-token and a working token from an earlier run, it only fetches
#      the current cluster list (with a lease to renew, it opens the renewal
#      page first).
#   2. It writes the token file ~/.kube/kubeconfig-<hub>.token and revokes the
#      earlier run's token at the hub: it is no longer on this machine, and
#      would only count against the user's token limit until it expired.
#   3. It updates your kubeconfig entry by entry with `kubectl config`: the
#      entries of this hub are replaced, nothing else is changed. An entry with
#      one of this hub's names is replaced too when the hub prefixes its names
#      ("vp-" by default): the name is this hub's. Without a prefix it may be
#      one of your own, so the script stops before changing anything. kubectl
#      rewrites the file, so comments and formatting are not kept; a backup is
#      made first. The hub's own kubeconfig is not kept beside yours: tools that
#      read every file in ~/.kube (OpenLens among them) would show each
#      cluster twice — a copy an earlier run left there is removed.
#
# --download-only saves the hub's kubeconfig as ~/.kube/kubeconfig-<hub>.yaml,
# which reads the token from the token file, and leaves your kubeconfig alone
# (so does a run without kubectl). --remove deletes this hub's entries from
# your kubeconfig and both files, and needs no connection to the hub; the
# access itself stays until its lease ends — revoke it in VorPilot.
#
# Everything runs inside main(), called on the last line: a download cut off
# half way runs nothing.

HUB="__VORPILOT_HUB__"
POLL_SECONDS=2
POLL_LIMIT=300 # 10 minutes
BACKUPS_KEPT=3

say() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die() { warn "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

sha256_hex() {
  if have shasum; then shasum -a 256 | cut -d' ' -f1
  elif have sha256sum; then sha256sum | cut -d' ' -f1
  elif have openssl; then openssl dgst -sha256 -r | cut -d' ' -f1
  else die "need shasum, sha256sum or openssl"
  fi
}

base64_decode() {
  base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A
}

# fetch TOKEN — GET /kube/-/kubeconfig into $WORK/kubeconfig; prints the HTTP
# status, 000 when the hub cannot be reached. The token goes to curl on stdin,
# never in its arguments, which other users can see in `ps`.
fetch() {
  code=$(printf 'header = "Authorization: Bearer %s"\n' "$1" |
    curl -sS -K - -o "$WORK/kubeconfig" -D "$WORK/headers" -w '%{http_code}' \
      "$HUB/kube/-/kubeconfig" 2>"$WORK/curl.err" || true)
  printf '%s' "${code:-000}"
}

# revoke TOKEN — DELETE /kube/-/token: the hub deletes the token the request
# carries, whatever its expiry. Prints the HTTP status, 000 when the hub
# cannot be reached.
revoke() {
  code=$(printf 'header = "Authorization: Bearer %s"\n' "$1" |
    curl -sS -K - -X DELETE -o /dev/null -w '%{http_code}' \
      "$HUB/kube/-/token" 2>"$WORK/curl.err" || true)
  printf '%s' "${code:-000}"
}

# The hub marks "renew your lease" with a Warning header on the 401.
lease_expired() { grep -qi '^warning:' "$WORK/headers" 2>/dev/null; }

# header NAME (lower case) — a response header's value.
header() {
  awk -v h="$1" '{ line = $0; sub(/\r$/, "", line); i = index(line, ":")
    if (i > 0 && tolower(substr(line, 1, i - 1)) == h) { v = substr(line, i + 1); sub(/^ +/, "", v); print v; exit } }' \
    "$WORK/headers" 2>/dev/null
}

hub_message() {
  sed -n 's/.*"message":"\([^"]*\)".*/\1/p' "$WORK/kubeconfig" 2>/dev/null | head -n 1
}

# signin_url PATH_WITH_QUERY — the page behind a fresh sign-in: oauth2-proxy
# signs in (or confirms the session with the identity provider) and comes back
# to PATH. Approval and renewal both need an ID token minutes old, and a page
# opened directly would lose its address on the way through the sign-in.
signin_url() {
  printf '%s/oauth2/start?rd=%s' "$HUB" "$(printf '%s' "$1" | sed -e 's#/#%2F#g' -e 's#?#%3F#g' -e 's#&#%26#g' -e 's#=#%3D#g')"
}

# Browsers get no stdin: under `curl | sh` it is the rest of this script.
open_url() {
  if [ -n "${WSL_DISTRO_NAME:-}" ] && have cmd.exe; then cmd.exe /c start "" "$1" </dev/null >/dev/null 2>&1 && return 0; fi
  if have open && [ "$(uname -s)" = Darwin ]; then open "$1" </dev/null >/dev/null 2>&1 && return 0; fi
  if have xdg-open && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then xdg-open "$1" </dev/null >/dev/null 2>&1 && return 0; fi
  return 1
}

# wait_for TOKEN — polls until the hub serves the kubeconfig. 401 (not
# approved or renewed yet), 503 and an unreachable hub are waited out; any
# other answer is final.
wait_for() {
  n=0
  while [ "$n" -lt "$POLL_LIMIT" ]; do
    sleep "$POLL_SECONDS"
    status=$(fetch "$1")
    case "$status" in
      200) printf '\n'; return 0 ;;
      401 | 503 | 000) printf '.' ;;
      *) printf '\n'; die "the hub answered $status: $(hub_message)" ;;
    esac
    n=$((n + 1))
  done
  printf '\n'
  die "timed out waiting; run the command again"
}

# names FILE JSONPATH — one name per line, empty ones dropped.
names() { kubectl --kubeconfig "$1" config view -o "jsonpath=$2" | grep -v '^$' || true; }

usage() {
  say "VorPilot kubectl setup for $HUB"
  say ""
  say "  (no option)       get this hub's clusters and add them to your kubeconfig"
  say "  --download-only   only save them as $OWN, your kubeconfig unchanged"
  say "  --remove          delete this hub's entries from your kubeconfig and its files here"
  say "  --reuse-token     keep the token of an earlier run instead of approving a new one"
  say ""
  say "VORPILOT_SETUP=merge|download|remove and VORPILOT_REUSE_TOKEN=1 in the environment"
  say "do the same; an option wins."
}

# The kubeconfig changed: the first file of KUBECONFIG, else ~/.kube/config;
# k runs kubectl on it.
set_target() {
  TARGET="${KUBECONFIG:-}"
  TARGET="${TARGET%%:*}"
  [ -n "$TARGET" ] || TARGET="${KUBE_DIR}/config"
}
k() { kubectl --kubeconfig "$TARGET" "$@"; }

# hub_entries — this hub's entries in $TARGET now: clusters whose server is
# under $HUB/kube/, their contexts, and the users only those contexts use or
# that read this hub's token file. Lists in $WORK/old-{clusters,contexts,users};
# $WORK/contexts holds every context as "name<TAB>cluster<TAB>user". Without a
# kubeconfig every list is empty, and none is made.
hub_entries() {
  if [ ! -e "$TARGET" ]; then
    for list in old-clusters contexts old-contexts old-users; do : >"$WORK/$list"; done
    return 0
  fi
  k config view -o 'jsonpath={range .clusters[*]}{.name}{"\t"}{.cluster.server}{"\n"}{end}' |
    awk -F '\t' -v p="$HUB/kube/" '$1 != "" && index($2, p) == 1 { print $1 }' >"$WORK/old-clusters"
  k config view -o 'jsonpath={range .contexts[*]}{.name}{"\t"}{.context.cluster}{"\t"}{.context.user}{"\n"}{end}' >"$WORK/contexts"
  awk -F '\t' 'NR == FNR { old[$1] = 1; next } $1 != "" && ($2 in old) { print $1 }' "$WORK/old-clusters" "$WORK/contexts" >"$WORK/old-contexts"
  {
    awk -F '\t' 'NR == FNR { old[$1] = 1; next } ($2 in old) { drop[$3] = 1; next } { keep[$3] = 1 }
      END { for (u in drop) if (u != "" && !(u in keep)) print u }' "$WORK/old-clusters" "$WORK/contexts"
    k config view -o 'jsonpath={range .users[*]}{.name}{"\t"}{.user.tokenFile}{"\n"}{end}' |
      awk -F '\t' -v f="$TOKEN_FILE" -v g="$LEGACY_TOKEN" '$1 != "" && ($2 == f || $2 == g) { print $1 }'
  } | sort -u >"$WORK/old-users"
}

# backup_target — copies $TARGET aside before a change (BACKUP: the copy, ""
# for an empty file), keeping the newest few: each holds every credential of
# the kubeconfig.
backup_target() {
  BACKUP=""
  [ -s "$TARGET" ] || return 0
  BACKUP="${TARGET}.bak-$(date +%Y%m%d-%H%M%S)"
  cp -p "$TARGET" "$BACKUP"
  say "Backup of $TARGET: $BACKUP"
  for old in "${TARGET}".bak-*; do [ -e "$old" ] && printf '%s\n' "$old"; done |
    sort -r | awk -v keep="$BACKUPS_KEPT" 'NR > keep' |
    while IFS= read -r old; do rm -f "$old"; done
}

# delete_old — deletes the entries listed in $WORK/old-*.
delete_old() {
  while IFS= read -r name; do k config delete-context "$name" >/dev/null; done <"$WORK/old-contexts"
  while IFS= read -r name; do k config delete-cluster "$name" >/dev/null; done <"$WORK/old-clusters"
  while IFS= read -r name; do k config delete-user "$name" >/dev/null; done <"$WORK/old-users"
}

# remove_all — --remove: this hub's entries out of the kubeconfig, its files
# out of ~/.kube. Local only: the hub is not asked.
remove_all() {
  if have kubectl; then
    set_target
    hub_entries
    if [ -s "$WORK/old-clusters" ] || [ -s "$WORK/old-users" ]; then
      CURRENT=$(k config current-context 2>/dev/null || true)
      backup_target
      delete_old
      if [ -n "$CURRENT" ] && grep -qxF "$CURRENT" "$WORK/old-contexts"; then
        k config unset current-context >/dev/null
        say "Your current context $CURRENT was this hub's; pick another: kubectl config use-context <name>"
      fi
      say "Removed $(grep -c . "$WORK/old-contexts" || true) context(s) of $HUB from $TARGET."
    else
      say "$TARGET holds nothing of $HUB."
    fi
  else
    say "kubectl is not installed: your kubeconfig was not checked."
  fi
  for f in "$OWN" "$TOKEN_FILE" "$LEGACY_OWN" "$LEGACY_TOKEN"; do
    if [ -e "$f" ]; then rm -f "$f"; say "Deleted $f"; fi
  done
  say "Your access through $HUB stays until its lease ends: revoke it in VorPilot if this machine should lose it."
}

main() {
  set -eu
  case "$HUB" in https://*) ;; *) die "this script must be downloaded from a VorPilot hub" ;; esac

  # The hub host as file names use it (kubeaccess.HubHost).
  HOST=$(printf '%s' "${HUB#https://}" | tr -c 'A-Za-z0-9._-' '-' | sed -e 's/--*/-/g' -e 's/^[-.]*//' -e 's/[-.]*$//')
  KUBE_DIR="${HOME}/.kube"
  OWN="${KUBE_DIR}/kubeconfig-${HOST}.yaml"
  TOKEN_FILE="${KUBE_DIR}/kubeconfig-${HOST}.token"
  # The names of these files in earlier versions: a merge and --remove clear them, and
  # the merge revokes the token in them (--download-only leaves them, as it
  # leaves the kubeconfig entries that may still read the old token file).
  LEGACY_OWN="${KUBE_DIR}/vorpilot-${HOST}.yaml"
  LEGACY_TOKEN="${KUBE_DIR}/vorpilot-${HOST}.token"

  MODE="${VORPILOT_SETUP:-merge}"
  REUSE="${VORPILOT_REUSE_TOKEN:-}"
  for arg in "$@"; do
    case "$arg" in
      --download-only) MODE=download ;;
      --remove) MODE=remove ;;
      --merge) MODE=merge ;;
      --reuse-token) REUSE=1 ;;
      -h | --help) usage; exit 0 ;;
      *) die "unknown option $arg (--help lists them)" ;;
    esac
  done
  case "$MODE" in merge | download | remove) ;; *) die "VORPILOT_SETUP is merge, download or remove, not $MODE" ;; esac
  case "$REUSE" in "" | 0) REUSE="" ;; 1) ;; *) die "VORPILOT_REUSE_TOKEN is 1 or empty, not $REUSE" ;; esac

  umask 077
  mkdir -p "$KUBE_DIR"
  WORK=$(mktemp -d "${KUBE_DIR}/.vp-setup.XXXXXX")
  trap 'rm -rf "$WORK"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  if [ "$MODE" = remove ]; then
    remove_all
    exit 0
  fi
  have curl || die "curl is required"

  # --- 1. A token from an earlier run, with --reuse-token ------------------
  # OLD: the earlier run's token, revoked once a new one is in the token file.
  OLD=""
  [ -s "$TOKEN_FILE" ] && OLD=$(head -n 1 "$TOKEN_FILE")
  TOKEN=""
  [ -n "$REUSE" ] && TOKEN="$OLD"
  if [ -n "$TOKEN" ]; then
    status=$(fetch "$TOKEN")
    case "$status" in
      200) ;;
      401)
        if lease_expired; then
          RENEW=$(signin_url /kubectl-renew.html)
          say "Your kubectl access needs a renewal; renew it in VorPilot."
          open_url "$RENEW" || say "Open this page in your browser:"
          say "  $RENEW"
          printf 'Waiting for the renewal'
          wait_for "$TOKEN"
        else
          say "The token from an earlier run no longer works; getting a new one."
          TOKEN=""
        fi
        ;;
      000) die "cannot reach $HUB: $(cat "$WORK/curl.err")" ;;
      *) die "the hub answered $status: $(hub_message)" ;;
    esac
  fi

  # --- 2. A new token, approved in the browser ----------------------------
  if [ -z "$TOKEN" ]; then
    [ -r /dev/urandom ] || die "/dev/urandom is required"
    ID=$(od -An -N10 -tx1 /dev/urandom | tr -d ' \n')
    SECRET=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')
    HASH=$(printf '%s' "$SECRET" | sha256_hex)
    [ "${#ID}" -eq 20 ] && [ "${#SECRET}" -eq 43 ] && [ "${#HASH}" -eq 64 ] || die "could not generate a token"
    TOKEN="vpt_${ID}_${SECRET}"
    CODE=$(printf '%s' "$HASH" | cut -c1-8 | tr 'a-f' 'A-F' | sed 's/^\(....\)/\1-/')
    MACHINE=$(hostname 2>/dev/null | tr -d '\n' | tr -c 'A-Za-z0-9.-' '-' | cut -c1-40)
    URL=$(signin_url "/kubectl-approve.html?id=$ID&hash=$HASH&host=${MACHINE:-unknown}")
    if [ -n "$OLD" ] && [ -z "$REUSE" ]; then
      say "Getting a new token: approve it as the user kubectl should act as. The earlier run's token is"
      say "revoked once the new one is approved; to keep using it instead, run the command with --reuse-token."
    fi
    say ""
    say "Approve kubectl access for this machine in VorPilot."
    say "Check that the page shows this code: $CODE"
    say ""
    open_url "$URL" || say "Open this page in your browser:"
    say "  $URL"
    say ""
    printf 'Waiting for the approval'
    wait_for "$TOKEN"
  fi

  # --- 3. Write -----------------------------------------------------------
  ACTS_AS=$(header x-vorpilot-user)
  # Every entry name of the file starts with it; empty from a hub without a
  # prefix (or one too old to send it).
  NAME_PREFIX=$(header x-vorpilot-name-prefix)
  SRC="$WORK/kubeconfig"
  printf '%s\n' "$TOKEN" >"$WORK/token"
  mv "$WORK/token" "$TOKEN_FILE"
  # The earlier token is off this machine now: revoke it, so it does not count
  # against the token limit until it expires. 401: it was no longer valid.
  if [ -n "$OLD" ] && [ "$OLD" != "$TOKEN" ]; then
    case "$(revoke "$OLD")" in
      204) say "Revoked the earlier run's token." ;;
      401) ;;
      *) warn "Could not revoke the earlier run's token; revoke it in VorPilot: Settings, kubectl access." ;;
    esac
  fi
  # save_own — keeps the hub's kubeconfig as $OWN, for use on its own. Its user
  # reads the token file like the merged entries below, so the secret is on
  # this machine once. The hub writes the token as the line "token: <token>"
  # (kubeaccess.BuildKubeconfig, pinned by its test); the path goes in as a
  # single-quoted YAML string. awk gets the token from its environment, never
  # as an argument; any other trace of it in the file stops the run.
  save_own() {
    VORPILOT_T="$TOKEN" VORPILOT_F="$TOKEN_FILE" awk '
      BEGIN { t = ENVIRON["VORPILOT_T"]; f = ENVIRON["VORPILOT_F"]; gsub("\047", "\047\047", f) }
      { line = $0; sub(/^ +/, "", line) }
      line == "token: " t { match($0, /^ */); print substr($0, 1, RLENGTH) "tokenFile: \047" f "\047"; done++; next }
      index($0, t) > 0 { left++ }
      { print }
      END { exit (done == 1 && left == 0) ? 0 : 1 }' "$SRC" >"$WORK/own" ||
      die "the hub's kubeconfig holds its token in an unexpected form; nothing was saved (the token file is $TOKEN_FILE)"
    mv "$WORK/own" "$OWN"
    say "Saved $OWN${ACTS_AS:+ (kubectl acts as $ACTS_AS)}"
  }

  if ! have kubectl; then
    save_own
    say "kubectl is not installed, so your kubeconfig was not changed."
    say "Use the file directly: kubectl --kubeconfig $OWN get namespaces"
    exit 0
  fi
  set_target
  hub_entries

  if [ "$MODE" = download ]; then
    save_own
    say "Your kubeconfig was not changed. Use the file directly: kubectl --kubeconfig $OWN get namespaces"
    if [ -s "$WORK/old-contexts" ]; then
      warn ""
      warn "$TARGET also holds this hub's contexts from an earlier run: $(tr '\n' ' ' <"$WORK/old-contexts")"
      warn "Tools that read every file in $KUBE_DIR (OpenLens among them) show these clusters twice."
      warn "Run the command without --download-only to keep them in $TARGET only."
    fi
    exit 0
  fi

  # --- 4. Merge, entry by entry -------------------------------------------
  mkdir -p "$(dirname "$TARGET")"
  [ -e "$TARGET" ] || : >"$TARGET"
  # The entries to add.
  names "$SRC" '{range .clusters[*]}{.name}{"\n"}{end}' >"$WORK/new-clusters"
  names "$SRC" '{range .contexts[*]}{.name}{"\n"}{end}' >"$WORK/new-contexts"
  USER_NAME=$(names "$SRC" '{.users[0].name}')
  [ -n "$USER_NAME" ] || die "the hub served a kubeconfig without a user"

  # Entries with one of these names that the server check above did not count
  # as this hub's: from a file merged by hand, an earlier run against another
  # address of the hub, an older hub.
  same_names() { # existing-names new-names hub-owned-names → new names present, not yet this hub's
    awk 'FILENAME == ARGV[1] { have[$0] = 1; next } FILENAME == ARGV[2] { mine[$0] = 1; next }
      ($0 in have) && !($0 in mine) { print }' "$1" "$3" "$2"
  }
  names "$TARGET" '{range .clusters[*]}{.name}{"\n"}{end}' >"$WORK/all-clusters"
  names "$TARGET" '{range .contexts[*]}{.name}{"\n"}{end}' >"$WORK/all-contexts"
  names "$TARGET" '{range .users[*]}{.name}{"\n"}{end}' >"$WORK/all-users"
  printf '%s\n' "$USER_NAME" >"$WORK/new-users"
  same_names "$WORK/all-clusters" "$WORK/new-clusters" "$WORK/old-clusters" >"$WORK/same-clusters"
  same_names "$WORK/all-contexts" "$WORK/new-contexts" "$WORK/old-contexts" >"$WORK/same-contexts"
  same_names "$WORK/all-users" "$WORK/new-users" "$WORK/old-users" >"$WORK/same-users"
  taken=$(cat "$WORK/same-clusters" "$WORK/same-contexts" "$WORK/same-users" | sort -u | tr '\n' ' ')
  if [ -n "$taken" ] && [ -n "$NAME_PREFIX" ]; then
    # Every name the hub serves starts with its prefix: these entries are this
    # hub's, and are replaced like the others.
    say "Replacing entries with this hub's names (prefix $NAME_PREFIX): $taken"
    cat "$WORK/same-clusters" >>"$WORK/old-clusters"
    cat "$WORK/same-contexts" >>"$WORK/old-contexts"
    cat "$WORK/same-users" >>"$WORK/old-users"
    # The users of the replaced contexts go too when no other context uses
    # them: after the hub moved to a new address its user entry, named after
    # the old host, would be left behind.
    # FILENAME, not NR == FNR: either list may be empty.
    awk -F '\t' 'FILENAME == ARGV[1] { gone[$0] = 1; next } ($1 in gone) { drop[$3] = 1; next } { keep[$3] = 1 }
      END { for (u in drop) if (u != "" && !(u in keep)) print u }' "$WORK/old-contexts" "$WORK/contexts" |
      awk 'FILENAME == ARGV[1] { have[$0] = 1; next } !($0 in have)' "$WORK/old-users" - >"$WORK/orphan-users"
    cat "$WORK/orphan-users" >>"$WORK/old-users"
  elif [ -n "$taken" ]; then
    # Without a prefix the names may be the user's own: stop before any change.
    warn "These names of $HUB are taken by your own entries in $TARGET: $taken"
    warn "Your kubeconfig was not changed. Rename yours, or ask an administrator to set a name prefix."
    save_own
    warn "Meanwhile use the file directly: kubectl --kubeconfig $OWN get namespaces"
    exit 1
  fi

  backup_target
  delete_old

  # The user reads the token from the token file, so the secret is never an
  # argument of a command. Its name has no dots (kubeaccess.UserEntryName):
  # `config set` splits the path at dots.
  k config set-credentials "$USER_NAME" >/dev/null
  k config set "users.$USER_NAME.tokenFile" "$TOKEN_FILE" >/dev/null
  kubectl --kubeconfig "$SRC" config view --raw \
    -o 'jsonpath={range .clusters[*]}{.name}{"\t"}{.cluster.server}{"\t"}{.cluster.certificate-authority-data}{"\n"}{end}' >"$WORK/clusters"
  while IFS="$(printf '\t')" read -r name server ca; do
    [ -n "$name" ] || continue
    if [ -n "$ca" ]; then
      printf '%s' "$ca" | base64_decode >"$WORK/ca.crt"
      k config set-cluster "$name" --server="$server" --certificate-authority="$WORK/ca.crt" --embed-certs=true >/dev/null
    else
      k config set-cluster "$name" --server="$server" >/dev/null
    fi
  done <"$WORK/clusters"
  kubectl --kubeconfig "$SRC" config view -o 'jsonpath={range .contexts[*]}{.name}{"\t"}{.context.cluster}{"\n"}{end}' >"$WORK/pairs"
  while IFS="$(printf '\t')" read -r name cluster; do
    [ -n "$name" ] || continue
    k config set-context "$name" --cluster="$cluster" --user="$USER_NAME" >/dev/null
  done <"$WORK/pairs"

  COUNT=$(grep -c . "$WORK/new-contexts" || true)
  FIRST=$(head -n 1 "$WORK/new-contexts")
  say "Updated $TARGET: $COUNT cluster(s) from $HUB${ACTS_AS:+ (kubectl acts as $ACTS_AS)}."
  # A copy an earlier run kept beside the kubeconfig: tools that read every
  # file in ~/.kube would show each of these clusters twice.
  if [ -e "$OWN" ]; then
    rm -f "$OWN"
    say "Deleted $OWN, an earlier run's copy of these clusters."
  fi
  # No entry reads the old-named token file any more: its token is revoked and
  # both old-named files go.
  if [ -s "$LEGACY_TOKEN" ]; then
    LEGACY=$(head -n 1 "$LEGACY_TOKEN")
    if [ -n "$LEGACY" ] && [ "$LEGACY" != "$TOKEN" ] && [ "$LEGACY" != "$OLD" ]; then
      case "$(revoke "$LEGACY")" in
        204 | 401) ;;
        *) warn "Could not revoke the token in $LEGACY_TOKEN; revoke it in VorPilot: Settings, kubectl access." ;;
      esac
    fi
  fi
  for f in "$LEGACY_OWN" "$LEGACY_TOKEN"; do
    if [ -e "$f" ]; then rm -f "$f"; say "Deleted $f, a file of an earlier version."; fi
  done
  [ -n "$BACKUP" ] && say "kubectl rewrote the file, so comments and formatting are not kept."
  if [ -n "$FIRST" ]; then
    say ""
    say "Pick a cluster:  kubectl config use-context $FIRST"
    say "List them:       kubectl config get-contexts"
  fi
}

main "$@"
